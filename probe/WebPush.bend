import Base
import ../../bend-crypto/Big.bend as B
import ../../bend-crypto/P256.bend as E
import ../../bend-wire/Wire.bend as W
import ../../bend-radix/Radix.bend as Rx
import ../WebPush.bend as P

# WebPush.bend against web-push itself (Haskell: Web.WebPush.Internal's
# webPushEncrypt on the same inputs: RFC 8291 section 5's keys, secret and
# salt, its message, 5 bytes of padding), the endpoints' audiences, a
# refused key, and a JWT: its header and claims as aeson writes them, its
# signature RFC 6979's (the same each time: the token here was verified
# with crypton's ECDSA against the key's public point).
# Prints a line each, "ok" or "FAIL".

def pr.check(+name: String, +got: String, +want: String) -> String:
  +ok = String.eq(got, want)
  Bool.pick(String, ok, "ok   ", "FAIL ") ++ name ++ Bool.pick(String, ok, "", "\n  got:  " ++ got ++ "\n  want: " ++ want)

def pr.hex(+bs: List<&2, U32>) -> String:
  B.bn.show.bytes(bs)

def pr.as() -> List<&2, U32>:
  B.bn.hex.bytes("c9f58f89813e9f8e872e71f42aa64e1757c9254dcc62b72ddc010bb4043ea11c")

def pr.ua() -> List<&2, U32>:
  B.bn.hex.bytes("042571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a53339173168ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b0e")

def pr.b64(+s: String) -> List<&2, U32>:
  P.wp.dec(Rx.rx.unb64(s))

def pr.enc(r: Result<&2, &2, String, P.wp.Enc>) -> String:
  match r:
    case Done{P.wp.Enc{dh, body}}:
      pr.hex(dh) ++ " " ++ pr.hex(body)
    case Fail{why}:
      why

def pr.aud(m: Maybe<&2, String>) -> String:
  match m:
    case Some{a}:
      a
    case None{}:
      "none"

def pr.hs(hs: List<&2, W.wr.H>) -> String:
  match hs:
    case Nil{}:
      ""
    case Con{W.wr.H{n, v}, t}:
      n ++ ": " ++ v ++ "\n" ++ pr.hs(t)

def pr.req(r: Result<&2, &2, String, P.wp.Req>) -> String:
  match r:
    case Done{P.wp.Req{url, hs, body}}:
      url ++ "\n" ++ pr.hs(hs) ++ pr.hex(body)
    case Fail{why}:
      why

def pr.d() -> List<&2, U32>:
  B.bn.hex.bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")

# verified with crypton (Crypto.PubKey.ECC.ECDSA.verify, SHA256) against
# pr.d's public point; one character of its signature or claims changed,
# refused
def pr.jwt() -> String:
  "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE3MDAwMDAwMDAsInN1YiI6Im1haWx0bzoifQ.OQS2-T8iFS9vI-f9iYHELkxglkLOZtoIN_CK_hJ1pmhDUBor5reZsI43DJM2jFelV1F1NeWTxjgdkz8jb3daTg"

# the request: Crypto-Key's dh is RFC 8291's as_public, its body
# webPushEncrypt's, its JWT pr.jwt (now + 3000 s)
def pr.request() -> String:
  "https://push.example.net/s/1\nTTL: 3600\nContent-Type: application/octet-stream\nAuthorization: WebPush " ++ pr.jwt() ++ "\nCrypto-Key: dh=BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8;p256ecdsa=BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk\nContent-Encoding: aesgcm\nEncryption: salt=DGv6ra1nlYgDCS1FRnbzlw\ne2a959443cd1b8c2fcbfe10fcffdd399e32e39687e8638a8ff157c999c2791465c28367c60f3e9af80bd693558a50f85dff62790a75fe0c9daf86b31cff394c2"

def pr.keys(m: Maybe<&2, P.wp.Keys>) -> String:
  match m:
    case Some{k}:
      pr.hex(P.wp.pub(k))
    case None{}:
      "none"

def main() -> IO(Unit):
  +c = E.ec.curve()
  +msg = W.wr.utf8.of("When I grow up, I want to be a watermelon")
  do IO<Unit>:
    IO.print(String.join([
      pr.check("webPushEncrypt's body, RFC 8291's keys", pr.enc(P.wp.encrypt(c, pr.as(), pr.ua(), pr.b64("BTBZMqHH6r4Tts7J_aSIgg"), pr.b64("DGv6ra1nlYgDCS1FRnbzlw"), 5n, msg)), "04fe33f4ab0dea71914db55823f73b54948f41306d920732dbb9a59a53286482200e597a7b7bc260ba1c227998580992e93973002f3012a28ae8f06bbb78e5ec0f e2a959443cd1b8c2fcbfe10fcffdd399e32e39687e8638a8ff157c999c2791465c28367c60f3e9af80bd693558a50f85dff62790a75fe0c9daf86b31cff394c2"),
      pr.check("a key no point: refused", pr.enc(P.wp.encrypt(c, pr.as(), List.append(&2, U32, List.take(&2, U32, pr.ua(), 64n), [15]), pr.b64("BTBZMqHH6r4Tts7J_aSIgg"), pr.b64("DGv6ra1nlYgDCS1FRnbzlw"), 5n, msg)), "the subscription's key (p256dh) is no point on P-256"),
      pr.check("an https endpoint's audience", pr.aud(P.wp.aud("https://fcm.googleapis.com/fcm/send/abc:def")), "https://fcm.googleapis.com"),
      pr.check("a port is not in it", pr.aud(P.wp.aud("http://127.0.0.1:3500/push?x")), "http://127.0.0.1"),
      pr.check("no http: none", pr.aud(P.wp.aud("ftp://x/y")), "none"),
      pr.check("the claims as aeson writes them", P.wp.claims("https://push.example.net", 1700000000n, ""), "{\"aud\":\"https://push.example.net\",\"exp\":1700000000,\"sub\":\"mailto:\"}"),
      pr.check("a key's public point", pr.keys(P.wp.keys(c, pr.d())), "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"),
      pr.check("key 0: none", pr.keys(P.wp.keys(c, B.bn.bytes(B.bn.zero()))), "none"),
      pr.check("VAPID's JWT", P.wp.jwt(c, pr.d(), "https://push.example.net", 1700000000n, ""), pr.jwt()),
      pr.check("the request", pr.req(P.wp.request(c, P.wp.Cfg{P.wp.Keys{pr.d(), E.ec.public(c, pr.d())}, "", 3600n, 1699997000n}, P.wp.Sub{"https://push.example.net/s/1", Rx.rx.b64(True{}, False{}, pr.ua()), "BTBZMqHH6r4Tts7J_aSIgg"}, P.wp.Rand{pr.as(), pr.b64("DGv6ra1nlYgDCS1FRnbzlw"), 5n}, msg)), pr.request())], "\n"))
