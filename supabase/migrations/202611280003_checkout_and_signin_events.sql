-- Migration 0003: Sign-in event persistence and customer checkout order persistence

ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS last_sign_in_at TIMESTAMPTZ;

-- 1. Sign-In Events (persisted whenever an authenticated user signs in)
CREATE TABLE IF NOT EXISTS public.sign_in_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT 'Security Analyst',
  user_agent TEXT,
  signed_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sign_in_events_user_time
  ON public.sign_in_events (user_id, signed_in_at DESC);

ALTER TABLE public.sign_in_events ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.sign_in_events FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.sign_in_events TO service_role;
GRANT SELECT ON TABLE public.sign_in_events TO authenticated;

DROP POLICY IF EXISTS "sign_in_events_select_own_or_admin" ON public.sign_in_events;
CREATE POLICY "sign_in_events_select_own_or_admin"
  ON public.sign_in_events FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id OR public.is_admin());

DROP POLICY IF EXISTS "sign_in_events_insert_own" ON public.sign_in_events;

-- 2. Customer Checkout Orders (persisted via trusted backend service_role)
CREATE TABLE IF NOT EXISTS public.checkout_orders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  order_code TEXT NOT NULL UNIQUE,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  customer_name TEXT NOT NULL CHECK (char_length(customer_name) BETWEEN 2 AND 100),
  customer_email TEXT,
  shipping_address TEXT NOT NULL CHECK (char_length(shipping_address) BETWEEN 5 AND 300),
  items JSONB NOT NULL DEFAULT '[]'::jsonb,
  total INTEGER NOT NULL CHECK (total >= 0),
  status TEXT NOT NULL DEFAULT 'Order Confirmed',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_checkout_orders_user_created
  ON public.checkout_orders (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_checkout_orders_code
  ON public.checkout_orders (order_code);

ALTER TABLE public.checkout_orders ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.checkout_orders FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.checkout_orders TO service_role;
GRANT SELECT ON TABLE public.checkout_orders TO authenticated;

DROP POLICY IF EXISTS "checkout_orders_select_own_or_admin" ON public.checkout_orders;
CREATE POLICY "checkout_orders_select_own_or_admin"
  ON public.checkout_orders FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id OR public.is_admin());

DROP POLICY IF EXISTS "checkout_orders_insert_authenticated" ON public.checkout_orders;
DROP POLICY IF EXISTS "checkout_orders_insert_guest" ON public.checkout_orders;
