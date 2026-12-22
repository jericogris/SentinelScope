-- SentinelScope PostgreSQL Initialization Script
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Log database initialization
DO $$
BEGIN
   RAISE NOTICE 'Initializing SentinelScope database schemas and extensions...';
END
$$;
