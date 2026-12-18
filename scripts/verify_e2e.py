import http.cookiejar
import json
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18080"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def req(path, method="GET", body=None, cookie_header=None):
    headers = {}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if cookie_header:
        headers["Cookie"] = cookie_header
    r = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with opener.open(r, timeout=8) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), BASE + path

status, html, _ = req("/login")
assert status == 200 and 'value="phuhuynh"' not in html, f"/login unexpected: {status}"
print("[PASS] /login renders without autofill")

test_user = f"e2e_{int(time.time())}"
test_pass = "Password@2026!"

status, body, _ = req("/auth/register", "POST", {"username": test_user, "password": test_pass})
assert status == 201, f"/auth/register new user failed: {status} {body}"
print(f"[PASS] /auth/register created {test_user} (201)")

status, body, _ = req("/auth/register", "POST", {"username": test_user, "password": test_pass})
assert status == 409, f"/auth/register duplicate failed: {status} {body}"
print("[PASS] /auth/register duplicate returned 409")

status, body, _ = req("/auth/login", "POST", {"username": test_user, "password": test_pass})
assert status == 200, f"/auth/login failed: {status} {body}"
session_cookie = next((c for c in cj if c.name == "ogk_session"), None)
assert session_cookie is not None, "Missing ogk_session cookie"
cookie_hdr = f"ogk_session={session_cookie.value}"
print("[PASS] /auth/login issued session cookie")

for route in ("/parent", "/child"):
    st, txt, final_url = req(route, cookie_header=cookie_hdr)
    assert st == 200 and "/login" not in final_url and "int_parsing" not in txt, f"{route} failed: {st} url={final_url}"
    print(f"[PASS] {route} -> 200 (url={final_url})")

st, txt, _ = req("/api/children", cookie_header=cookie_hdr)
assert st == 200, f"/api/children failed: {st} {txt}"
kids = json.loads(txt).get("children", [])
print(f"[PASS] /api/children -> {len(kids)} child(ren)")

st_nf, txt_nf, _ = req(
    "/commands/99999999/ack",
    "POST",
    {"device_id": "dev-e2e", "applied_version": 1, "result_note": "check"},
    cookie_header=cookie_hdr,
)
assert st_nf == 404, f"Expected 404 for missing command_id, got {st_nf}: {txt_nf}"
print("[PASS] /commands/{missing}/ack -> 404")

if kids and kids[0].get("devices"):
    cid = kids[0]["id"]
    st_cmd, txt_cmd, _ = req(
        f"/commands/{cid}",
        "POST",
        {"command": "add_time", "minutes": 5, "reason": "e2e"},
        cookie_header=cookie_hdr,
    )
    if st_cmd == 200:
        cids = json.loads(txt_cmd).get("command_ids", [])
        if cids:
            pc_id = cids[0]
            dev_id = kids[0]["devices"][0]["id"]
            st1, t1, _ = req(f"/commands/{pc_id}/ack", "POST", {"device_id": dev_id, "result_note": "ok"}, cookie_header=cookie_hdr)
            st2, t2, _ = req(f"/commands/{pc_id}/ack", "POST", {"device_id": dev_id, "result_note": "ok"}, cookie_header=cookie_hdr)
            assert st1 == 200 and '"already_acked":false' in t1.replace(" ", ""), f"ACK 1 failed: {st1} {t1}"
            assert st2 == 200 and '"already_acked":true' in t2.replace(" ", ""), f"ACK 2 idempotency failed: {st2} {t2}"
            print(f"[PASS] /commands/{pc_id}/ack idempotency verified (false -> true)")