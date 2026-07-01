# qrapi-compat

`qrapi-compat` is a standalone QRAPI-compatible service for qsign.

It lives outside the `qsign/` module and does not import `qsign/internal/*`.
By default it embeds qsign through the public `qsign/pkg/qsignweb` wrapper, so
you do not need to start `qsign-web` separately.

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qrapi-compat
go run -tags unicorn ./cmd/qrapi-compat \
  --listen 127.0.0.1:8090 \
  --config ../qsign/config.json \
  --repo-root .. \
  --engine unicorn
```

To use an external `qsign-web` process instead, disable embedded mode:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qrapi-compat
go run ./cmd/qrapi-compat \
  --embedded-qsign=false \
  --listen 127.0.0.1:8090 \
  --upstream http://127.0.0.1:8088
```

Options can also be set with environment variables:

- `QRAPI_COMPAT_LISTEN`, default `127.0.0.1:8090`
- `QRAPI_COMPAT_UPSTREAM`, default `http://127.0.0.1:8088`
- `QRAPI_COMPAT_API_KEY`, optional upstream API key
- `QRAPI_COMPAT_TIMEOUT`, default `70s`
- `QRAPI_COMPAT_EMBEDDED_QSIGN`, default `true`
- `QRAPI_COMPAT_QSIGN_CONFIG`, embedded qsign config path
- `QRAPI_COMPAT_QSIGN_REPO_ROOT`, embedded qsign repo root
- `QRAPI_COMPAT_QSIGN_ENGINE`, default `unicorn`
- `QRAPI_COMPAT_DEFAULT_VERSION`, optional fallback version for requests that omit `version`; embedded mode defaults to qsign `init_version`

Supported endpoints:

- `POST /sign`, encrypted QRAPI envelope
- `GET/POST /signx`, plain query/form/JSON
- `POST /energy`, encrypted QRAPI envelope
- `GET/POST /energyx`, plain query/form/JSON
- `GET/POST /custom_energy`, plain query/form/JSON
- The same endpoints are available under `/v1` and `/v2`.
- Unprefixed endpoints are treated as `/v1` for old clients.

Parameter naming:

- `version`: qsign protocol/library version used by the embedded qsign engine.
- `qsign_version` or `protocol_version`: aliases for the same qsign protocol/library version.
- `sdk_version` or `sdkVersion`: SDK version used by QRAPI energy salt generation.
- In `/v1` and unprefixed `/energy` endpoints only, legacy `version` is still treated as `sdk_version` when `sdk_version` is absent. This keeps old QRAPI clients working.
- In `/v2`, energy requires `sdk_version` for the salt. `version` always selects the qsign engine version.
- `qsign/config.json` can restrict bootable qsign versions with `allowed_versions`.
- `android_id` and `androidId` are both accepted.
- `sub_cmd` and legacy `subCmd` are both accepted.
