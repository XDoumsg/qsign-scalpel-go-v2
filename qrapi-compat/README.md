# qrapi-compat

`qrapi-compat` is a standalone QRAPI-compatible service for qsign.

It lives outside the `qsign/` module and does not import `qsign/internal/*`.
By default it embeds qsign through the public `qsign/pkg/qsignserver` wrapper, so
you do not need to start `qsign-server` separately.

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qrapi-compat
go run -tags unicorn ./cmd/qrapi-compat \
  --listen 127.0.0.1:8090 \
  --config ../qsign/config.json \
  --repo-root .. \
  --engine unicorn
```

To use an external `qsign-server` process instead, disable embedded mode:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qrapi-compat
go run ./cmd/qrapi-compat \
  --embedded-qsign=false \
  --listen 127.0.0.1:8090 \
  --upstream http://127.0.0.1:8088
```

Options can also be set with environment variables:

- `QRAPI_COMPAT_LISTEN`, default `127.0.0.1:8090`; comma-separated addresses are accepted, for example `127.0.0.1:8090,127.0.0.1:8091`
- `QRAPI_COMPAT_UPSTREAM`, default `http://127.0.0.1:8088`
- `QRAPI_COMPAT_API_KEY`, optional upstream API key
- `QRAPI_COMPAT_TIMEOUT`, default `70s`
- `QRAPI_COMPAT_EMBEDDED_QSIGN`, default `true`
- `QRAPI_COMPAT_QSIGN_CONFIG`, embedded qsign config path
- `QRAPI_COMPAT_QSIGN_REPO_ROOT`, embedded qsign repo root
- `QRAPI_COMPAT_QSIGN_ENGINE`, default `unicorn`; overrides `qrapi_compat.engine` in config
- `QRAPI_COMPAT_DEFAULT_VERSION`, optional fallback qsign protocol/library version; embedded mode defaults to qsign `init_version`
- `QRAPI_COMPAT_PORT_DEFAULT_VERSIONS`, optional per-port fallback versions, for example `8090=9.1.55,8091=8.9.68`

The same per-port fallback can be set with `--port-default-versions`.
Explicit request qsign versions still win over the fallback. For example, a
`/v2` request with `version=9.1.55` uses `9.1.55` even when the listening port
is mapped to `8.9.68`.

The same startup defaults can also live in `qsign/config.json`:

```json
{
  "qrapi_compat": {
    "listen": ["127.0.0.1:8090", "127.0.0.1:8091"],
    "engine": "dynarmic",
    "default_version": "9.1.55",
    "port_default_versions": {
      "8090": "9.1.55",
      "8091": "8.9.68"
    }
  }
}
```

Command-line flags and environment variables take precedence over
`qrapi_compat` values from `config.json`.

Supported endpoints:

- `POST /sign`, encrypted QRAPI envelope
- `GET/POST /signx`, plain query/form/JSON
- `POST /energy`, encrypted QRAPI envelope
- `GET/POST /energyx`, plain query/form/JSON
- `GET/POST /custom_energy`, plain query/form/JSON
- The same endpoints are available under `/v1` and `/v2`.
- Unprefixed endpoints are treated as `/v1` for old clients.
- `GET/POST /qsign/*`, passthrough to qsign native endpoints such as `/qsign/sign` -> `/sign` and `/qsign/energy` -> `/energy`.

Parameter naming:

- For `/energy` and `/energyx`, `version` follows QRAPI semantics: it is the SDK version written into the energy salt.
- `sdk_version` or `sdkVersion`: aliases for the same QRAPI SDK version.
- `qsign_version` or `protocol_version`: qsign protocol/library version used by the embedded qsign engine; when omitted, the listener's port default or `QRAPI_COMPAT_DEFAULT_VERSION` is used.
- `qsign/config.json` can restrict bootable qsign versions with `allowed_versions`.
- `android_id` and `androidId` are both accepted.
- `sub_cmd` and legacy `subCmd` are both accepted.
