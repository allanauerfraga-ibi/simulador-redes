begin;

create function public.allannet_weekly_report(days integer default 7)
returns jsonb language plpgsql stable security invoker set search_path = '' as $$
declare since timestamptz;
begin
  if not public.teacher_access() then raise exception 'Relatório disponível apenas para professores.'; end if;
  if days is null or days not between 1 and 30 then raise exception 'Escolha de 1 a 30 dias.'; end if;
  since := now() - make_interval(days => days);
  return jsonb_build_object('desde', since, 'ate', now(), 'turmas', (
    select coalesce(jsonb_agg(to_jsonb(t) order by t.escola, t.turma), '[]')
    from (
      select e.school_code as escola, e.target_grade as serie, e.target_class as turma,
        count(distinct e.id) filter (where e.assessment_type = 'prova') as provas,
        count(distinct e.id) filter (where e.assessment_type = 'atividade') as atividades,
        count(a.id) filter (where a.status = 'submitted') as entregas_validas,
        count(a.id) filter (where a.status = 'expired') as entregas_expiradas,
        round(avg(a.score) filter (where a.status = 'submitted'), 2) as aproveitamento_medio_percentual
      from public.exams e
      left join public.exam_attempts a on e.id = a.exam_id and a.submitted_at between since and now()
      where e.teacher_id = auth.uid()
        and ((e.starts_at <= now() and e.ends_at >= since) or a.id is not null)
      group by e.school_code, e.target_grade, e.target_class
    ) t
  ));
end;
$$;

revoke all on function public.allannet_weekly_report(integer) from public, anon, authenticated;
grant execute on function public.allannet_weekly_report(integer) to authenticated;

commit;
