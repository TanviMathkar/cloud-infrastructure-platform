# cloud-infrastructure-platform

Interactive portfolio/demo cloud infrastructure platform dashboard by Tanvi Mathkar. Deployed with GitHub Pages: https://tanvimathkar.github.io/cloud-infrastructure-platform/

## AI Canop Data Pipeline Storage — designed up to 1 PB, unlimited with own connector disk

Live: https://tanvimathkar.github.io/cloud-infrastructure-platform/data-pipeline/

**Correct capacity wording:** Designed up to **1 PB (1000 TB)**, and effectively unlimited with her own connector disk. Actual storage equals the size of Tanvi's own Canop Connector server disk/NAS. Browser-only storage is limited to the browser IndexedDB quota. The website alone does not hold 1 PB, and no cloud platform connection is required.

Capacity selector in the UI: 30 TB / 100 TB / 500 TB / 1 PB (1000 TB) / Unlimited — own disk.

### Canop Connector (her own connector)

Code: `data-pipeline/connector/server.js` (Node/Express) with `package.json`.

```bash
cd data-pipeline/connector
npm install
CANOP_API_KEY=your-secret CANOP_DATA_DIR=/mnt/canop-storage CANOP_QUOTA_BYTES=1000000000000000 npm start
```

- `CANOP_QUOTA_BYTES` supports any size (e.g. 30 TB = 30000000000000, 1 PB = 1000000000000000; use a larger value for unlimited-by-disk).
- Endpoints: `GET /health`, `POST /upload` (chunked/resumable), `GET /download/:id`, `GET /list`, `DELETE /delete/:id`.
- Auth: `x-canop-api-key` header. Optional AES-256-GCM encryption at rest via `CANOP_ENCRYPTION_KEY`. SHA-256 checksums, versioning and quota enforcement.
- Architecture: Website (PIN lock, optional AES-GCM, SHA-256) -> Canop Connector API -> her own server disk/NAS -> metadata index for analytics, sentiment and chatbot.
- Put the connector behind HTTPS before exposing it on the internet. CORS allows only https://tanvimathkar.github.io by default (`CANOP_ORIGIN`).
