"""CertProof Lambda: issue certificates, verify by ID, verify by uploaded file."""
import base64, hashlib, hmac, io, json, os, re, uuid
from urllib.parse import unquote
from datetime import datetime, timezone

import boto3, qrcode
from boto3.dynamodb.conditions import Key
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

table = boto3.resource("dynamodb").Table(os.environ["TABLE"])
from botocore.config import Config
s3 = boto3.client("s3", config=Config(signature_version="s3v4"))
kms = boto3.client("kms")
BUCKET, KEY_ID = os.environ["BUCKET"], os.environ.get("KEY_ID", "")
SIGN_SECRET = os.environ.get("SIGN_SECRET", "")   # used when no KMS key is configured (HMAC-SHA256)


def resp(code, body):
    return {"statusCode": code, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload(item) -> bytes:
    """Canonical string that gets signed: binds the metadata to the file hash."""
    return "|".join(item[k] for k in ("certId", "name", "course", "date", "sha256")).encode()


def sign(item) -> str:
    if not KEY_ID:
        return hmac.new(SIGN_SECRET.encode(), payload(item), hashlib.sha256).hexdigest()
    r = kms.sign(KeyId=KEY_ID, Message=payload(item), MessageType="RAW", SigningAlgorithm="ECDSA_SHA_256")
    return base64.b64encode(r["Signature"]).decode()


def signature_ok(item) -> bool:
    if not KEY_ID:
        return hmac.compare_digest(item.get("signature", ""), sign({**item}))
    try:
        r = kms.verify(KeyId=KEY_ID, Message=payload(item), MessageType="RAW",
                       Signature=base64.b64decode(item["signature"]), SigningAlgorithm="ECDSA_SHA_256")
        return r["SignatureValid"]
    except kms.exceptions.KMSInvalidSignatureException:
        return False


def make_pdf(cert_id, name, course, date) -> bytes:
    buf = io.BytesIO()
    w, h = landscape(A4)
    c = canvas.Canvas(buf, pagesize=(w, h))
    c.setTitle(f"Certificate {cert_id}")
    c.setStrokeColor(colors.HexColor("#14213D")); c.setLineWidth(3); c.rect(24, 24, w - 48, h - 48)
    c.setLineWidth(0.8); c.rect(32, 32, w - 64, h - 64)
    c.setFillColor(colors.HexColor("#14213D"))
    c.setFont("Helvetica-Bold", 34); c.drawCentredString(w / 2, h - 110, "Certificate of Achievement")
    c.setFont("Helvetica", 15); c.drawCentredString(w / 2, h - 165, "This is to certify that")
    c.setFont("Helvetica-Bold", 30); c.drawCentredString(w / 2, h - 215, name)
    c.setFont("Helvetica", 15); c.drawCentredString(w / 2, h - 265, "has successfully completed / participated in")
    c.setFont("Helvetica-Bold", 22); c.drawCentredString(w / 2, h - 305, course)
    c.setFont("Helvetica", 14); c.drawCentredString(w / 2, h - 345, f"Date: {date}")
    qr = qrcode.make(f"{os.environ['FRONTEND_URL'].rstrip('/')}/?id={cert_id}")
    qb = io.BytesIO(); qr.save(qb, format="PNG"); qb.seek(0)
    c.drawImage(ImageReader(qb), w - 170, 50, 110, 110)
    c.setFont("Helvetica", 8); c.drawString(60, 62, f"Certificate ID: {cert_id}")
    c.drawString(60, 50, "Scan the QR code or visit the verifier page to confirm authenticity.")
    c.showPage(); c.save()
    return buf.getvalue()


def is_admin(event) -> bool:
    return hmac.compare_digest(event["headers"].get("x-admin-key", ""), os.environ["ADMIN_KEY"])


def issue(event):
    if not is_admin(event):
        return resp(401, {"error": "Invalid admin key"})
    b = json.loads(event.get("body") or "{}")
    name, course, date = (str(b.get(k, "")).strip() for k in ("name", "course", "date"))
    if not (name and course and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date)):
        return resp(400, {"error": "name, course and date (YYYY-MM-DD) are required"})
    cert_id = "CERT-" + uuid.uuid4().hex[:12].upper()
    pdf = make_pdf(cert_id, name, course, date)           # QR is already inside the file...
    item = {"certId": cert_id, "name": name, "course": course, "date": date,
            "sha256": sha256(pdf),                         # ...so the hash covers the final PDF
            "issuedAt": datetime.now(timezone.utc).isoformat()}
    item["signature"] = sign(item)
    s3.put_object(Bucket=BUCKET, Key=f"certs/{cert_id}.pdf", Body=pdf, ContentType="application/pdf")
    table.put_item(Item=item, ConditionExpression="attribute_not_exists(certId)")
    url = s3.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": f"certs/{cert_id}.pdf"}, ExpiresIn=900)
    return resp(200, {"certId": cert_id, "sha256": item["sha256"], "downloadUrl": url})


def public(item):
    out = {k: item[k] for k in ("certId", "name", "course", "date", "issuedAt", "sha256")}
    if item.get("revoked"):
        out.update(revoked=True, revokedAt=item.get("revokedAt"), revokeReason=item.get("revokeReason", ""))
    return out


def revoked_resp(item):
    return resp(200, {"status": "REVOKED", "certificate": public(item),
                      "message": "This certificate was genuine but has been withdrawn by the issuer."
                                 + (f" Reason: {item['revokeReason']}" if item.get("revokeReason") else "")})


def revoke(event):
    if not is_admin(event):
        return resp(401, {"error": "Invalid admin key"})
    b = json.loads(event.get("body") or "{}")
    cid = str(b.get("certId", "")).strip().upper()
    if not cid:
        return resp(400, {"error": "certId is required"})
    try:
        table.update_item(
            Key={"certId": cid}, ConditionExpression="attribute_exists(certId)",
            UpdateExpression="SET revoked = :t, revokedAt = :n, revokeReason = :r",
            ExpressionAttributeValues={":t": True, ":n": datetime.now(timezone.utc).isoformat(),
                                       ":r": str(b.get("reason", ""))[:200]})
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return resp(404, {"error": f"{cid} does not exist"})
    return resp(200, {"certId": cid, "revoked": True})


def verify_id(event):
    item = table.get_item(Key={"certId": event["pathParameters"]["id"].strip().upper()}).get("Item")
    if not item:
        return resp(404, {"status": "INVALID", "message": "No certificate with this ID was ever issued."})
    stored = s3.get_object(Bucket=BUCKET, Key=f"certs/{item['certId']}.pdf")["Body"].read()
    if sha256(stored) != item["sha256"] or not signature_ok(item):
        return resp(200, {"status": "TAMPERED", "message": "Record or stored file failed integrity check."})
    if item.get("revoked"):
        return revoked_resp(item)
    return resp(200, {"status": "GENUINE", "message": "Genuine and unmodified.", "certificate": public(item)})


def verify_file(event):
    b = json.loads(event.get("body") or "{}")
    try:
        data = base64.b64decode(b["file"], validate=True)
    except Exception:
        return resp(400, {"error": "file must be base64-encoded"})
    h = sha256(data)
    hits = table.query(IndexName="hash-index", KeyConditionExpression=Key("sha256").eq(h))["Items"]
    if hits and signature_ok(hits[0]):
        if hits[0].get("revoked"):
            return revoked_resp(hits[0])
        return resp(200, {"status": "GENUINE", "message": "Genuine and unmodified.", "certificate": public(hits[0])})
    cid = str(b.get("certId", "")).strip().upper()
    if cid and table.get_item(Key={"certId": cid}).get("Item"):
        return resp(200, {"status": "TAMPERED", "message": f"This file does not match the original issued as {cid}."})
    return resp(200, {"status": "INVALID", "message": "No issued certificate matches this file. It is invalid or has been modified."})


ROUTES = {"POST /issue": issue, "GET /verify/{id}": verify_id, "POST /verify-file": verify_file,
          "POST /revoke": revoke}


def route_of(event):
    """Works behind API Gateway (routeKey) and Lambda Function URLs (rawPath)."""
    rk = event.get("routeKey")
    if rk and rk != "$default":
        return rk
    m, path = event["requestContext"]["http"]["method"], event["rawPath"]
    if m == "GET" and path.startswith("/verify/"):
        event["pathParameters"] = {"id": unquote(path[len("/verify/"):])}
        return "GET /verify/{id}"
    return f"{m} {path}"


def handler(event, context):
    fn = ROUTES.get(route_of(event))
    return fn(event) if fn else resp(404, {"error": "not found"})
