-- The paid plan's price: $5 a month, or $50 a year (two months free). Polar charges what its two
-- products say, so set the same amounts there.
UPDATE plans SET price_monthly_cents = 500, price_yearly_cents = 5000 WHERE id = 'prefill';
