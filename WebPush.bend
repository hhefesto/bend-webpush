import Base
import ../bend-crypto/Big.bend as B
import ../bend-crypto/P256.bend as E
import ../bend-sha2/Sha2.bend as S
import ../bend-collections/src/crypto/aesgcm.bend as G
import ../bend-radix/Radix.bend as Rx
import ../bend-wire/Wire.bend as W
import ../bend-json/Json.bend as J

# WebPush: a push to a browser (the Haskell package web-push's
# Web.WebPush, 0.4's Internal: webPushEncrypt, webPushJWT and the
# request sendPushNotification makes): the payload encrypted as
# draft-ietf-webpush-encryption-04 says ("Content-Encoding: aesgcm") for
# the subscription's key (p256dh) and secret (auth), and the request's
# headers, VAPID's JWT among them (RFC 8292's draft: "Authorization:
# WebPush <JWT>", the server's key in Crypto-Key's p256ecdsa).
#
# Pure: what is random (the key of one push, its salt, its padding's
# length) and the time are given (bend-entropy reads random bytes); the
# request is a value the caller sends (POST to the endpoint, the headers,
# the body's bytes as they are).
#
# P-256 is bend-crypto's, HMAC-SHA256 bend-sha2's, AES-128-GCM
# bend-collections' (constant-time, bitsliced; proved equal to SP
# 800-38D), base64url bend-radix's.
#
# Where it differs from web-push: a subscription's key that is no point on
# P-256 (or not 65 bytes, 4 first) is refused before any work (web-push
# multiplies by it whatever it is), and ECDSA's k is RFC 6979's (web-push
# draws it at random): both signatures verify alike.
#
# Every def is prefixed `wp.` (a program's defs share one namespace).

def wp.b64(+bs: List<&2, U32>) -> String:
  Rx.rx.b64(True{}, False{}, bs)

def wp.utf8(+s: String) -> List<&2, U32>:
  W.wr.utf8.of(s)

def wp.cat(+a: List<&2, U32>, +b: List<&2, U32>) -> List<&2, U32>:
  List.append(&2, U32, a, b)

def wp.zeros(n: Nat) -> List<&2, U32>:
  match n:
    case 0n:
      []
    case 1n+p:
      0 <> wp.zeros(p)

# The keys
# --------

# a key pair: its private number's 32 bytes and its public point's 65
type wp.Keys is Data:
  wp.Keys{d: List<&2, U32>, pub: List<&2, U32>}

def wp.d(k: wp.Keys) -> List<&2, U32>:
  match k:
    case wp.Keys{d, pub}:
      d

def wp.pub(k: wp.Keys) -> List<&2, U32>:
  match k:
    case wp.Keys{d, pub}:
      pub

def wp.keys.at(ok: Bool, +c: E.ec.K, +d: List<&2, U32>) -> Maybe<&2, wp.Keys>:
  match ok:
    case True{}:
      Some{wp.Keys{d, E.ec.public(c, d)}}
    case False{}:
      None{}

# the pair of a private key's 32 bytes (readVAPIDKeys), or None when they
# stand for no key (0, or n or more)
def wp.keys(+c: E.ec.K, +d: List<&2, U32>) -> Maybe<&2, wp.Keys>:
  wp.keys.at(E.ec.private.ok(d) && Nat.is_eq(List.length(&2, U32, d), 32n), c, d)

# The payload's encryption (webPushEncrypt)
# -----------------------------------------

# "Content-Encoding: NAME", 0, the context, 1
def wp.info(+name: String, +ctx: List<&2, U32>) -> List<&2, U32>:
  wp.cat(wp.utf8("Content-Encoding: " ++ name), 0 <> wp.cat(ctx, [1]))

# "P-256", 0, then each key's length (2 bytes) and the key: the browser's,
# then the server's
def wp.context(+ua: List<&2, U32>, +as: List<&2, U32>) -> List<&2, U32>:
  wp.cat(wp.utf8("P-256"), wp.cat([0, 0, 65], wp.cat(ua, wp.cat([0, 65], as))))

# the content's key (16 bytes) and nonce (12)
type wp.Cn is Data:
  wp.Cn{cek: List<&2, U32>, nonce: List<&2, U32>}

def wp.cn(+auth: List<&2, U32>, +salt: List<&2, U32>, +shared: List<&2, U32>, +ctx: List<&2, U32>) -> wp.Cn:
  +ikm = S.sha.hmac(S.sha.hmac(auth, shared), wp.info("auth", []))
  +prk = S.sha.hmac(salt, ikm)
  wp.Cn{List.take(&2, U32, S.sha.hmac(prk, wp.info("aesgcm", ctx)), 16n), List.take(&2, U32, S.sha.hmac(prk, wp.info("nonce", ctx)), 12n)}

# the padding's length (2 bytes), as many zeros, the message
def wp.pad(+n: Nat, +msg: List<&2, U32>) -> List<&2, U32>:
  +u = U32.from_nat(n)
  U32.shrn(u, 8n) <> U32.and(u, 255) <> wp.cat(wp.zeros(n), msg)

# what the push's body is, with the server's key of this push (65 bytes:
# Crypto-Key's dh)
type wp.Enc is Data:
  wp.Enc{dh: List<&2, U32>, body: List<&2, U32>}

def wp.sealed(+dh: List<&2, U32>, m: Maybe<&2, List<&2, U32>>) -> Result<&2, &2, String, wp.Enc>:
  match m:
    case Some{ct}:
      Done{wp.Enc{dh, ct}}
    case None{}:
      Fail{"AES-GCM refused the content's key or nonce"}

def wp.seal(+dh: List<&2, U32>, k: wp.Cn, +padded: List<&2, U32>) -> Result<&2, &2, String, wp.Enc>:
  match k:
    case wp.Cn{cek, nonce}:
      wp.sealed(dh, G.aes128_gcm_encrypt(cek, nonce, [], padded))

def wp.encrypt.at(+ua: List<&2, U32>, +auth: List<&2, U32>, +salt: List<&2, U32>, +dh: List<&2, U32>, +padded: List<&2, U32>, m: Maybe<&2, List<&2, U32>>) -> Result<&2, &2, String, wp.Enc>:
  match m:
    case Some{shared}:
      wp.seal(dh, wp.cn(auth, salt, shared, wp.context(ua, dh)), padded)
    case None{}:
      Fail{"the subscription's key (p256dh) is no point on P-256"}

# msg's bytes encrypted for the browser's key ua (65 bytes) and secret auth
# (16), with the server's key of this push as (its private 32 bytes), salt
# (16 bytes) and pad zeros before the message: the body (the padded
# message's ciphertext, then the tag's 16 bytes)
def wp.encrypt(+c: E.ec.K, +as: List<&2, U32>, +ua: List<&2, U32>, +auth: List<&2, U32>, +salt: List<&2, U32>, +pad: Nat, +msg: List<&2, U32>) -> Result<&2, &2, String, wp.Enc>:
  wp.encrypt.at(ua, auth, salt, E.ec.public(c, as), wp.pad(pad, msg), E.ec.shared(c, as, ua))

# VAPID's JWT (webPushJWT)
# ------------------------

def wp.quote(+s: String) -> String:
  J.js.quote(s, "")

# the JWT's header and claims, as aeson writes them (an object's keys in
# order): the audience, when it expires (seconds since 1970), the sender
def wp.claims(+aud: String, +exp: Nat, +email: String) -> String:
  "{\"aud\":" ++ wp.quote(aud) ++ ",\"exp\":" ++ Nat.show(exp) ++ ",\"sub\":" ++ wp.quote("mailto:" ++ email) ++ "}"

def wp.signed(+c: E.ec.K, +d: List<&2, U32>, +input: String) -> String:
  input ++ "." ++ wp.b64(E.ec.sign(c, d, wp.utf8(input)))

# the token: header.claims.signature, each base64url without padding, the
# signature ES256's (r, then s, 32 bytes each) by the server's key d
def wp.jwt(+c: E.ec.K, +d: List<&2, U32>, +aud: String, +exp: Nat, +email: String) -> String:
  wp.signed(c, d, wp.b64(wp.utf8("{\"alg\":\"ES256\",\"typ\":\"JWT\"}")) ++ "." ++ wp.b64(wp.utf8(wp.claims(aud, exp, email))))

# An endpoint's audience
# ----------------------

# up to the first of : / ? #
def wp.host(s: String) -> String:
  match s:
    case SNil{}:
      ""
    case SCon{Chr{+c}, t}:
      W.wr.if(String, U32.is_eq(c, 58) || U32.is_eq(c, 47) || U32.is_eq(c, 63) || U32.is_eq(c, 35), u => "", u => SCon{Chr{c}, wp.host(t)})

def wp.aud.at(https: Bool, http: Bool, +url: String) -> Maybe<&2, String>:
  match https:
    case True{}:
      Some{"https://" ++ wp.host(String.drop(url, 8n))}
    case False{}:
      match http:
        case True{}:
          Some{"http://" ++ wp.host(String.drop(url, 7n))}
        case False{}:
          None{}

# the scheme and host of an endpoint (http-client's `secure` and `host`:
# no port), or None when it is no http or https URL
def wp.aud(+url: String) -> Maybe<&2, String>:
  wp.aud.at(String.starts_with(url, "https://"), String.starts_with(url, "http://"), url)

# The request (sendPushNotification)
# ----------------------------------

# a subscription: its endpoint, its key p256dh and secret auth (base64url,
# as the browser gave them)
type wp.Sub is Data:
  wp.Sub{endpoint: String, p256dh: String, auth: String}

# what one push draws at random: its key's 32 bytes, the salt's 16, the
# padding's length (web-push: 0 to 20)
type wp.Rand is Data:
  wp.Rand{key: List<&2, U32>, salt: List<&2, U32>, pad: Nat}

# the request to POST to the endpoint
type wp.Req is Data:
  wp.Req{url: String, headers: List<&2, W.wr.H>, body: List<&2, U32>}

# TTL (seconds), the type, the JWT, the keys, the encoding, the salt
def wp.headers(+ttl: Nat, +jwt: String, +dh: List<&2, U32>, +vapid: List<&2, U32>, +salt: List<&2, U32>) -> List<&2, W.wr.H>:
  [W.wr.H{"TTL", Nat.show(ttl)},
   W.wr.H{"Content-Type", "application/octet-stream"},
   W.wr.H{"Authorization", "WebPush " ++ jwt},
   W.wr.H{"Crypto-Key", "dh=" ++ wp.b64(dh) ++ ";p256ecdsa=" ++ wp.b64(vapid)},
   W.wr.H{"Content-Encoding", "aesgcm"},
   W.wr.H{"Encryption", "salt=" ++ wp.b64(salt)}]

def wp.dec(m: Maybe<&2, List<&2, U32>>) -> List<&2, U32>:
  match m:
    case Some{bs}:
      bs
    case None{}:
      []

# what a push's settings are: the server's keys, the sender's address
# (the JWT's sub: "mailto:" and it), the TTL, the time (seconds since 1970)
type wp.Cfg is Data:
  wp.Cfg{vapid: wp.Keys, email: String, ttl: Nat, now: Nat}

def wp.req.at(e: Result<&2, &2, String, wp.Enc>, g: wp.Cfg, +c: E.ec.K, +url: String, +aud: String, +salt: List<&2, U32>) -> Result<&2, &2, String, wp.Req>:
  match e:
    case Fail{why}:
      Fail{why}
    case Done{wp.Enc{dh, body}}:
      match g:
        case wp.Cfg{+vapid, email, ttl, now}:
          Done{wp.Req{url, wp.headers(ttl, wp.jwt(c, wp.d(vapid), aud, Nat.add(now, 3000n), email), dh, wp.pub(vapid), salt), body}}

def wp.req.aud(m: Maybe<&2, String>, s: wp.Sub, r: wp.Rand, +c: E.ec.K, +g: wp.Cfg, +msg: List<&2, U32>) -> Result<&2, &2, String, wp.Req>:
  match m:
    case None{}:
      Fail{"the endpoint is no http or https URL"}
    case Some{aud}:
      match s:
        case wp.Sub{url, p256dh, auth}:
          match r:
            case wp.Rand{key, +salt, pad}:
              wp.req.at(wp.encrypt(c, key, wp.dec(Rx.rx.unb64(p256dh)), wp.dec(Rx.rx.unb64(auth)), salt, pad, msg), g, c, url, aud, salt)

def wp.sub.url(s: wp.Sub) -> String:
  match s:
    case wp.Sub{endpoint, p256dh, auth}:
      endpoint

# the request of a push of msg's bytes (the message's JSON, UTF-8) to
# subscription s, its JWT expiring 3000 s after g's time: or why there is
# none (an endpoint no URL, a key no point)
def wp.request(+c: E.ec.K, +g: wp.Cfg, +s: wp.Sub, +r: wp.Rand, +msg: List<&2, U32>) -> Result<&2, &2, String, wp.Req>:
  wp.req.aud(wp.aud(wp.sub.url(s)), s, r, c, g, msg)
