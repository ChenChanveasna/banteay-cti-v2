-- 015 - a third reason a report names a node: the ransomware group that posted the listing (ADR 0037).
--
-- A leak-site tracker item (`MoneyGram By the gentlemen`) names a victim and the group that posted it.
-- The group is linked to the report with its own role so that it is not counted as an indicator
-- (`indicator_count`, the "with indicators" filter and report corroboration read only 'mention').
ALTER TABLE report_nodes DROP CONSTRAINT report_nodes_role_check;
ALTER TABLE report_nodes ADD CONSTRAINT report_nodes_role_check CHECK (role IN ('mention', 'victim', 'group'));

COMMENT ON COLUMN report_nodes.role IS
    'mention: an indicator the report names. victim: an organisation a ransomware leak-site listing names; not an IOC. '
    'group: the ransomware group that posted that listing.';
