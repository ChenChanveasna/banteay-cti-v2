-- 013 - raise each observable's TLP to the most restricted pulse in its current OTX answer (ADR 0031).
--
-- Until now no write path passed a TLP, so every observable was 'clear' whatever its sources said,
-- and STIX export / Telegram alerts (which filter on observables.tlp) could not see a restriction.
-- From now on the writer raises it on each answer; this brings the rows written before that up to
-- date. Same rules as the adapter: 'white' is 'clear', an unknown label is 'amber' (fail closed),
-- and the value only ever rises (GREATEST follows the tlp_t enum order).
UPDATE observables o
   SET tlp = GREATEST(o.tlp, x.tlp)
  FROM (SELECT so.node_id,
               max(CASE lower(trim(p->>'tlp'))
                       WHEN 'white' THEN 'clear'
                       WHEN 'clear' THEN 'clear'
                       WHEN 'green' THEN 'green'
                       WHEN 'amber' THEN 'amber'
                       WHEN 'amber+strict' THEN 'amber+strict'
                       WHEN 'red' THEN 'red'
                       ELSE 'amber'
                   END::tlp_t) AS tlp
          FROM source_observations so
          JOIN sources s ON s.id = so.source_id AND s.slug = 'otx'
         CROSS JOIN LATERAL jsonb_array_elements(
               CASE WHEN jsonb_typeof(so.evidence->'pulses') = 'array' THEN so.evidence->'pulses' ELSE '[]'::jsonb END) p
         WHERE so.is_current AND so.status = 'ok' AND COALESCE(trim(p->>'tlp'), '') <> ''
         GROUP BY so.node_id) x
 WHERE x.node_id = o.node_id AND x.tlp > o.tlp;
