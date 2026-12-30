# odoh-relay-vercel

A small universal ODoH (RFC 9230) relay for Vercel.

## Deploy
1. Import this repository at vercel.com (Add New > Project).
2. Deploy. No settings are needed: any public ODoH target works.
3. Add a rate limit for `/api/relay` in the Vercel Firewall.

## Use
    https://odoh-relay.vercel.app/api/relay,YOUR-TARGET/dns-query

The function writes no logs of its own. Vercel may still record requests.
