# CertProof

Tamper-proof certificate issuance and verification using **SHA-256 + AWS KMS digital signatures + QR codes**. No blockchain.

## How it works
1. **Issue** (`frontend/admin.html`): admin enters name, course, date. Lambda generates a PDF with a unique ID and QR code.
2. **Fingerprint**: SHA-256 of the *final* PDF is computed, signed with a KMS ECDSA P-256 key (private key never leaves AWS), then metadata + hash + signature go to DynamoDB and the PDF to a private S3 bucket.
3. **Verify** (`frontend/index.html`): scan the QR (opens `?id=...`), type the ID, or upload the PDF. Result is one of:
   - **GENUINE**: hash matches an issued record and the signature is valid.
   - **TAMPERED**: ID exists but the file differs (or the stored record failed its integrity check).
   - **REVOKED**: it was genuine but the issuer has withdrawn it (with reason).
   - **INVALID**: no issued certificate matches.

```
GitHub Pages (static UI) -> API Gateway (HTTP API) -> Lambda -> DynamoDB (records + hash index)
                                                           |-> S3 (PDFs)   |-> KMS (sign/verify)
```

## Deploy
Prereqs: AWS CLI configured, [SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html), Docker (for `--use-container`).

```bash
sam build --use-container
sam deploy --guided      # asks for AdminKey (12+ chars) and FrontendUrl
```
`FrontendUrl` = `https://<your-github-username>.github.io/<repo-name>`.
Set `AllowedOrigin` to `https://<your-github-username>.github.io` so only your site can call the API from a browser.

Then:
1. Copy the `ApiUrl` output into `frontend/config.js`.
2. Push to GitHub, enable **Settings -> Pages -> Source: GitHub Actions**. The workflow publishes `frontend/`.
3. Open `/admin.html`, issue a certificate, then test it on the main page.

## Cost (200-credit account)
DynamoDB on-demand, Lambda, HTTP API, S3 stay within free tier at demo scale. The only fixed cost is the **KMS key (~$1/month)**. Run `sam delete` when finished.

## Included hardening
- Revocation (`/revoke`, admin page), CORS locked via `AllowedOrigin`, API throttling (10 req/s, burst 20), bulk CSV issuing on the admin page (`name,course,date` header).

## Security notes / next steps
- The admin key is a shared secret: fine for an MVP; swap in Amazon Cognito for real issuer accounts.
- Verify-by-upload is limited to ~4 MB PDFs (Lambda payload limit).
- Certificates edited in Canva/Photoshop get a different hash, so they never match an issued record.
