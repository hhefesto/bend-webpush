# webpush: Web Push (web-push's Web.WebPush)

A push to a browser in Bend, as the Haskell package web-push (0.4, its
`Web.WebPush.Internal`) makes one:

- `wp.encrypt`: the payload encrypted for a subscription's key (p256dh)
  and secret (auth) as draft-ietf-webpush-encryption-04 says
  (`Content-Encoding: aesgcm`): ECDH on P-256, the HMAC steps to the
  content's key and nonce, 2 bytes of padding's length and as many zeros
  before the message, AES-128-GCM with its 16-byte tag after.
- `wp.jwt`: VAPID's JWT, `{"alg":"ES256","typ":"JWT"}` and
  `{"aud":...,"exp":...,"sub":"mailto:..."}` as aeson writes them,
  signed with ES256 (r then s).
- `wp.request`: the request to POST to the endpoint: TTL, Content-Type,
  `Authorization: WebPush <JWT>`, `Crypto-Key: dh=...;p256ecdsa=...`,
  `Content-Encoding: aesgcm`, `Encryption: salt=...`, and the body's
  bytes; or why there is none (an endpoint that is no http or https URL,
  a key that is no point on P-256).

Pure: what one push draws at random (its key's 32 bytes, the salt's 16,
the padding's length) and the time (seconds since 1970) are given, so a
push is a value: draw the bytes with
[bend-entropy](https://github.com/hhefesto/bend-entropy), read the time
where you have it, and send the request with what you have (curl).

Where it differs from web-push: a subscription's key that is no point on
the curve is refused before any work, and ECDSA's k is RFC 6979's (web-push
draws it at random); both signatures verify alike.

`probe/WebPush.bend` checks it against web-push itself (`webPushEncrypt`
on RFC 8291 section 5's keys, secret and salt: the same body), the
endpoints' audiences, the refusals, and a JWT verified with crypton's
ECDSA.

**Parallel**: one push is a chain (its keys, then its encryption); many
pushes are apart, so a sender can make each on its own thread.

## This repository

Written for xpsoasis (its Bend backend, which replaces a Haskell one).
It stands on [bend-crypto](https://github.com/hhefesto/bend-crypto)
(P-256), [bend-sha2](https://github.com/hhefesto/bend-sha2) (HMAC),
[bend-collections](https://github.com/Giulio2002/bend-collections)
(Giulio Rebuffo's AES-GCM: constant-time, bitsliced, proved equal to SP
800-38D; MIT), [bend-radix](https://github.com/hhefesto/bend-radix)
(base64url), [bend-wire](https://github.com/hhefesto/bend-wire) (headers,
UTF-8) and [bend-json](https://github.com/hhefesto/bend-json) (a string
quoted).

**Using it.** Bend imports by path: clone this repository as
`bend-webpush/` beside your code, with each of those beside it
(bend-collections at the commit the flake pins), and import it:
`import ../bend-webpush/WebPush.bend as P`. In a Nix build, copy the
flake's inputs there.

**Checks** (`nix flake check`, with the pinned Bend 2.0.39):
`bend WebPush.bend --check-only` (`modules`), and the probe run, every
line "ok" (`probes`).

**License**: MIT (`LICENSE`).
