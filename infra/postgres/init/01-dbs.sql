-- Runs once on first init of the pgdata volume. `warden` db/user come from POSTGRES_DB/POSTGRES_USER.
CREATE DATABASE litellm OWNER warden;
CREATE DATABASE langfuse OWNER warden;
