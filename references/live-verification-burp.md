# Optional Burp / Proxy Adapter

Load this adapter only when an authorized proxy capability is available. Discover
the actual exposed tools first; names and transports vary by environment.

Common Burp MCP capabilities may include:

- `send_http1_request` and `send_http2_request` for controlled requests;
- `get_proxy_http_history_regex` for locating sanitized captures;
- `generate_collaborator_payload` for an explicitly approved OOB test;
- `get_collaborator_interactions` for bounded callback polling.

Treat missing or renamed tools as `UNAVAILABLE`, not as a reason to improvise a
live request. Keep the request defined in `test-plan.json`, use one changed
variable, and copy only sanitized observations into `verification.json`.

For curl-through-proxy workflows, use an approved proxy CA rather than disabling
TLS verification:

```bash
curl --silent --show-error \
  --proxy "${BURP_PROXY}" \
  --cacert "${BURP_CA_FILE}" \
  --config "${AUTH_FILE}" \
  --max-time 10 \
  "${AUTHORIZED_NONPROD_URL}"
```

Do not print the curl config, proxy history containing raw credentials, or reusable
cookies/tokens. Remove or redact sensitive captures according to the authorization
and retention policy.
