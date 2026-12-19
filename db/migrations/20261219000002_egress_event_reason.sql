-- migrate:up
-- Why the proxy reported an attempt (not_allowlisted, private_address, sni_mismatch, dns_failed,
-- bad_request, allowed, ...); lets infrastructure failures be told apart from policy denials.
ALTER TABLE egress_events ADD COLUMN reason TEXT;

-- migrate:down
ALTER TABLE egress_events DROP COLUMN reason;
