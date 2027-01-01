# cloud-infrastructure-platform
Interactive portfolio/demo cloud infrastructure platform dashboard by Tanvi Mathkar. Deployed with GitHub Pages.


## AI Canop Data Pipeline Storage — 30 TB secure architecture

Live: https://tanvimathkar.github.io/cloud-infrastructure-platform/data-pipeline/

GitHub Pages/browser IndexedDB cannot truly hold 30 TB. The UI is designed for 30 TB; true 30 TB requires a secure cloud backend (Google Cloud Storage, AWS S3 or Azure Blob) with encryption at rest/in transit, IAM least-privilege, short-lived signed URLs, versioning, lifecycle policies and audit logging. Never put long-lived secret keys in the browser.

### Architecture
Browser UI (PIN lock, optional AES-GCM client-side encryption, SHA-256 checksum) -> Backend signed-URL service (Cloud Run / Lambda / Azure Functions, IAM service identity) -> short-lived signed URL (minutes) -> GCS/S3/Azure Blob (30 TB) -> metadata index for analytics, sentiment and chatbot.

### Sample backend (Cloud Run, Node.js)
```js
const { Storage } = require('@google-cloud/storage');
const storage = new Storage(); // IAM service account; no keys in browser
app.post('/signed-url', async (req, res) => {
  const file = storage.bucket(process.env.BUCKET).file(req.body.name);
  const [uploadUrl] = await file.getSignedUrl({
    version: 'v4', action: 'write',
    expires: Date.now() + 10 * 60 * 1000,
    contentType: req.body.type
  });
  res.json({ uploadUrl });
});
```
AWS equivalent: Lambda + S3 presigned PUT. Azure equivalent: Azure Functions + Blob SAS.

### CORS
Allow only origin https://tanvimathkar.github.io with methods PUT/GET/HEAD on the bucket/container (GCS CORS JSON, S3 bucket CORS, Azure storage CORS). Restrict to your exact origin in production.
