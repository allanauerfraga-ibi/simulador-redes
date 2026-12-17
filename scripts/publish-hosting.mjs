import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { gzipSync } from 'node:zlib';

const firebase = 'https://firebasehosting.googleapis.com/v1beta1';
const ciSite = process.env.HOSTING_SITE;
const consentFiles = ['index.html', 'consent.js', 'consent.css'].map(name => '/oauth/consent/' + name);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const publish = process.argv.includes('--publish');

function authenticate() {
  const token = process.env.HOSTING_ACCESS_TOKEN;
  if (!token) throw Error('Credencial temporária do Firebase ausente.');
  return 'Bearer ' + token;
}

function filesIn(directory, prefix = '') {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    if (entry.name.startsWith('.') || entry.isSymbolicLink() || entry.name === 'node_modules') return [];
    const name = prefix + entry.name;
    if (name === 'oauth') return [];
    return entry.isDirectory() ? filesIn(join(directory, entry.name), name + '/') : [name];
  });
}

function deploymentTargets() {
  if (ciSite === 'allanfraga') {
    const directory = resolve('dist');
    return [{ site: ciSite, directory, files: filesIn(directory) }];
  }
  if (ciSite === 'allannet-edu-allanfraga') return [{ site: ciSite, directory: resolve('.'), files: ['index.html'] }];
  throw Error('Destino do Firebase desconhecido.');
}

function hosting(authorization) {
  return async (route, method = 'GET', body) => {
    const response = await fetch(firebase + route, {
      method, headers: { authorization, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error', signal: AbortSignal.timeout(18000),
    });
    if (!response.ok) throw Error(route + ' HTTP ' + response.status);
    return response.json();
  };
}

async function listFiles(api, version) {
  const files = {};
  let page;
  do {
    const query = new URLSearchParams({ pageSize: '1000' });
    if (page) query.set('pageToken', page);
    const response = await api('/' + version + '/files?' + query);
    for (const { path, hash } of response.files || []) {
      if (!path?.startsWith('/') || !/^[0-9a-f]{64}$/.test(hash || '')) throw Error('Arquivo inesperado em ' + version);
      files[path] = hash;
    }
    page = response.nextPageToken;
  } while (page);
  return files;
}

async function publicHash(site, path) {
  const response = await fetch(`https://${site}.web.app${path}?verify=${Date.now()}`, { signal: AbortSignal.timeout(12000) });
  if (!response.ok || new URL(response.url).origin !== `https://${site}.web.app`) throw Error(site + path + ' HTTP ' + response.status);
  const bytes = Buffer.from(await response.arrayBuffer());
  return sha(bytes);
}

async function prepare(api, target) {
  const { site, directory, files } = target;
  const channel = `/sites/${site}/channels/live`;
  const live = (await api(channel)).release?.version?.name;
  if (!live?.startsWith(`sites/${site}/versions/`)) throw Error('Versão atual não confirmada em ' + site);
  const [{ config }, original] = await Promise.all([api('/' + live), listFiles(api, live)]);
  if (!original['/index.html'] || !consentFiles.every(route => original[route])) {
    throw Error('Página inicial ou arquivos de consentimento ausentes na versão atual de ' + site);
  }
  const consent = ['/oauth/consent', ...consentFiles.slice(1)];
  const checks = new Map(await Promise.all(consent.map(async route => [route, await publicHash(site, route)])));
  const blobs = new Map();
  const expected = { ...original };
  for (const file of files) {
    const route = '/' + file;
    const bytes = readFileSync(resolve(directory, file));
    const compressed = gzipSync(bytes, { level: 9 });
    const hash = sha(compressed);
    expected[route] = hash;
    blobs.set(hash, compressed);
    checks.set(route, sha(bytes));
  }
  return { site, channel, live, config: config || {}, original, expected, blobs, checks };
}

async function stage(api, authorization, target) {
  const { site, config, expected, original, live, blobs } = target;
  if (Object.entries(expected).every(([path, hash]) => original[path] === hash)) return live;
  const version = (await api(`/sites/${site}/versions`, 'POST', { config })).name;
  if (!version?.startsWith(`sites/${site}/versions/`) || version === live) throw Error('Destino inesperado em ' + site);
  const populated = await api('/' + version + ':populateFiles', 'POST', { files: expected });
  const needed = populated.uploadRequiredHashes || [];
  if (needed.some(hash => !blobs.has(hash))) throw Error('O Firebase não encontrou um arquivo da versão atual de ' + site);
  if (needed.length) {
    const url = new URL(populated.uploadUrl);
    if (url.origin !== 'https://upload-firebasehosting.googleapis.com' || url.pathname !== `/upload/${version}/files`) {
      throw Error('Destino de upload inesperado em ' + site);
    }
    await Promise.all(needed.map(async hash => {
      const result = await fetch(url.href + '/' + hash, {
        method: 'POST', headers: { authorization, 'content-type': 'application/octet-stream' },
        body: blobs.get(hash), redirect: 'error', signal: AbortSignal.timeout(20000),
      });
      if (!result.ok) throw Error('Upload de ' + site + ' HTTP ' + result.status);
    }));
  }
  const finalized = await api('/' + version + '?update_mask=status', 'PATCH', { status: 'FINALIZED' });
  if (finalized.status !== 'FINALIZED') throw Error('Versão incompleta em ' + site);
  const staged = await listFiles(api, version);
  if (Object.keys(staged).length !== Object.keys(expected).length
      || Object.entries(expected).some(([path, hash]) => staged[path] !== hash)) throw Error('Arquivos divergentes em ' + site);
  return version;
}

async function release(api, target, version) {
  const { site, channel, live, checks } = target;
  if ((await api(channel)).release?.version?.name !== live) throw Error('Outra publicação alterou ' + site);
  if (version !== live) {
    const result = await api(`${channel}/releases?versionName=${encodeURIComponent(version)}`, 'POST', {
      message: 'Atualização acadêmica com preservação do consentimento OAuth',
    });
    if (result.version?.name !== version) throw Error('Publicação não confirmada em ' + site);
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    const verified = await Promise.allSettled([...checks].map(async ([path, hash]) => await publicHash(site, path) === hash));
    if (verified.every(result => result.status === 'fulfilled' && result.value)) {
      console.log(`${site} publicado e verificado, incluindo OAuth (${version})`);
      return;
    }
    if (attempt < 4) await delay(2500);
  }
  throw Error(`Versão publicada em ${site}, mas a verificação HTTP ainda não confirmou os arquivos.`);
}

try {
  const authorization = authenticate();
  const api = hosting(authorization);
  const prepared = await Promise.all(deploymentTargets().map(target => prepare(api, target)));
  for (const target of prepared) console.log(`Versão atual verificada: ${target.live}`);
  if (publish) {
    const versions = await Promise.all(prepared.map(target => stage(api, authorization, target)));
    for (const [index, target] of prepared.entries()) await release(api, target, versions[index]);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
