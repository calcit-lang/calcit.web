
{}
  :about "|Machine-generated snapshot. Do not edit directly — changes will be overwritten. Use `calcit query` to inspect and `calcit edit`/`calcit tree` to modify. Run `calcit docs agents --contract` before mutations; use `--full` for first orientation or changed contract digest. Manual edits must follow format and schema conventions, then run `calcit edit format`."
  :package |calcit.web
  :entries $ {}
    :default $ {} (:init-fn 'calcit.web.test/main!) (:reload-fn 'calcit.web.test/reload!) (:target :native)
      :modules $ []
    :http-demo $ {} (:description "|WASI HTTP 0.2 demo service") (:init-fn 'calcit.web.demo/handle-request) (:reload-fn 'calcit.web.demo/reload!) (:target :native)
      :modules $ []
  :files $ {}
    'calcit.web.auth $ %{} 'FileEntry
      :defs $ {}
        'AuthPrincipal $ %{} 'CodeEntry
          :doc "|Authenticated caller identity carried across JWTs, encrypted session cookies, and WebContext."
          :code $ quote $ defstruct AuthPrincipal (:subject String)
            :roles $ List String
            :issued-at-ms Number
            :expires-at-ms Number
            :session-id String
          :schema $ quote StructDef
        'base64url->buffer $ %{} 'CodeEntry
          :doc "|Strictly decode RFC 4648 §5 Base64URL into an immutable Buffer."
          :code $ quote $ defn base64url->buffer (s)
            if (.empty? s)
              Result :ok $ &buffer
              match (base64url-decode-bytes s)
                (:err msg) (Result :err msg)
                (:ok bs)
                  hex->buffer $ hex-encode-bytes bs
          :schema $ quote $ Fn String
            -> $ Result Buffer String
        'buffer->base64url $ %{} 'CodeEntry
          :doc "|Encode an immutable Buffer as unpadded RFC 4648 §5 Base64URL."
          :code $ quote $ defn buffer->base64url (buf)
            if
              = (.len buf) 0
              , | $ match
                hex-decode-bytes $ buffer->hex buf
                (:ok bs) (base64url-encode-bytes bs)
                (:err _) |
          :schema $ quote $ Fn Buffer (-> String)
          :tests $ [] $ %{} 'TestEntry (:name |rfc4648-vectors)
            :code $ quote $ do
              assert= | $ calcit.web.auth/buffer->base64url $ &buffer
              assert= |Zg $ calcit.web.auth/buffer->base64url $ .to-utf8-bytes |f
              assert= |Zm9vYmFy $ calcit.web.auth/buffer->base64url $ .to-utf8-bytes |foobar
              assert= |-_8 $ calcit.web.auth/buffer->base64url $ &buffer 251 255
              assert=
                Result :ok $ &buffer 251 255
                calcit.web.auth/base64url->buffer |-_8
            :tags $ #{} :pure
        'buffer->hex $ %{} 'CodeEntry
          :doc "|Encode an immutable Buffer into a lowercase hexadecimal String."
          :code $ quote $ defn buffer->hex (buf)
            if
              = (.len buf) 0
              , | $ let
                  edn $ .trim (format-cirru-edn buf true) "|\n"
                if (.starts-with? edn "|buf ") (.strip-prefix edn "|buf ") |
          :schema $ quote $ Fn Buffer (-> String)
        'decode-and-check-principal $ %{} 'CodeEntry
          :doc "|Decode verified JWT payload claims and enforce expires-at-ms > now-ms."
          :code $ quote $ defn decode-and-check-principal (payload-b64 now-ms)
            match (base64url-decode payload-b64)
              (:err msg)
                Result :err $ str "|invalid JWT payload encoding: " msg
              (:ok payload-text)
                match (json:parse payload-text)
                  (:err msg)
                    Result :err $ str "|invalid JWT payload JSON: " msg
                  (:ok doc)
                    match (json->principal doc)
                      (:err msg) (Result :err msg)
                      (:ok principal)
                        if
                          > (:expires-at-ms principal) now-ms
                          Result :ok principal
                          Result :err "|JWT has expired"
          :schema $ quote $ Fn String Number
            -> $ Result AuthPrincipal String
          :tags $ #{} :internal
        'decode-json-roles-loop $ %{} 'CodeEntry
          :doc "|Validate and extract List<String> from JsonValue array."
          :code $ quote $ defn decode-json-roles-loop (xs idx total acc)
            if (>= idx total) (Result :ok acc)
              match (.get xs idx)
                (:none) (Result :ok acc)
                (:some item)
                  match item
                    (:string r)
                      recur xs (+ idx 1) total $ .append acc r
                    _ $ Result :err "|invalid 'roles' claim: expected array of strings"
          :schema $ quote $ Fn (List JsonValue) Number Number (List String)
            -> $ Result (List String) String
          :tags $ #{} :internal
        'decode-qr-login-payload $ %{} 'CodeEntry
          :doc "|Strictly decode and validate QR login payload claims from JsonValue and check now-ms <= exp."
          :code $ quote $ defn decode-qr-login-payload (doc now-ms)
            match doc
              (:object obj)
                match (.get obj |p)
                  (:some p-jv)
                    match p-jv
                      (:string purpose)
                        if
                          not $ = purpose |qr_login
                          Result :err "|invalid QR login token purpose"
                          match (.get obj |u)
                            (:some u-jv)
                              match u-jv
                                (:string username)
                                  if (.empty? username)
                                    Result :err "|invalid QR login token username: cannot be empty"
                                    match (.get obj |exp)
                                      (:some exp-jv)
                                        match exp-jv
                                          (:number exp)
                                            if
                                              not $ finite-timestamp? exp
                                              Result :err "|invalid QR login token expiration"
                                              if (<= now-ms exp) (Result :ok username) (Result :err "|QR login token has expired")
                                          _ $ Result :err "|invalid QR login token expiration: expected number"
                                      (:none) (Result :err "|missing 'exp' claim in QR login token")
                                _ $ Result :err "|invalid QR login token username: expected string"
                            (:none) (Result :err "|missing 'u' claim in QR login token")
                      _ $ Result :err "|invalid QR login token purpose: expected string"
                  (:none) (Result :err "|missing 'p' claim in QR login token")
              _ $ Result :err "|expected JSON object for QR login token payload"
          :schema $ quote $ Fn JsonValue Number
            -> $ Result String String
          :tags $ #{} :internal
        'derive-ed25519-public-key $ %{} 'CodeEntry
          :doc "|Derive 32-byte Ed25519 verifying public key from a 32-byte Ed25519 secret seed."
          :code $ quote $ defn derive-ed25519-public-key (seed32) (ed25519-public-key seed32)
          :schema $ quote $ Fn Buffer
            -> $ Result Buffer String
        'encode-jwt-header $ %{} 'CodeEntry
          :doc "|Encode a canonical JWT JOSE header as unpadded Base64URL."
          :code $ quote $ defn encode-jwt-header (alg)
            let
                hdr $ JsonValue :object $ {}
                  |alg $ JsonValue :string alg
                  |typ $ JsonValue :string |JWT
              base64url-encode $ .to-json hdr
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'finite-timestamp? $ %{} 'CodeEntry
          :doc "|Check that a numeric timestamp is finite and within safe IEEE-754 bounds."
          :code $ quote $ defn finite-timestamp? (n)
            and (= n n) (> n -9007199254740991) (< n 9007199254740991)
          :schema $ quote $ Fn Number (-> Bool)
          :tags $ #{} :internal
        'hash-password $ %{} 'CodeEntry
          :doc "|Hash a UTF-8 password with Argon2id using 16 cryptographically secure random salt bytes."
          :code $ quote $ defn hash-password (password)
            match (&secure-random-bytes Result 16 "|secure-random-bytes failed")
              (:err msg) (Result :err msg)
              (:ok salt) (hash-password-with-salt password salt)
          :schema $ quote $ Fn String
            -> $ Result String String
            :features :io
        'hash-password-with-salt $ %{} 'CodeEntry
          :doc "|Deterministically hash a UTF-8 password with Argon2id (m=19456 KiB, t=2, p=1) using an explicit salt (>= 8 bytes)."
          :code $ quote $ defn hash-password-with-salt (password salt)
            argon2id-hash (.to-utf8-bytes password) salt
          :schema $ quote $ Fn String Buffer
            -> $ Result String String
        'hex->buffer $ %{} 'CodeEntry
          :doc "|Strictly decode an even-length hexadecimal String into an immutable Buffer."
          :code $ quote $ defn hex->buffer (hex-str)
            if
              = (.len hex-str) 0
              Result :ok $ &buffer
              match (hex-decode-bytes hex-str)
                (:err msg) (Result :err msg)
                (:ok _)
                  try-parse-cirru-edn-as (str "|buf " hex-str) Buffer
          :schema $ quote $ Fn String
            -> $ Result Buffer String
        'issue-qr-login-token $ %{} 'CodeEntry
          :doc "|Encrypt a short-lived QR login token for username as <b64url(nonce12)>.<b64url(ciphertext)> using ChaCha20-Poly1305 with QR login AAD."
          :code $ quote $ defn issue-qr-login-token (key32 username now-ms ttl-ms)
            cond
                not $ = (.len key32) 32
                Result :err "|ChaCha20-Poly1305 QR login key must be 32 bytes"
              (.empty? username) (Result :err "|QR login username cannot be empty")
              (not (finite-timestamp? now-ms))
                Result :err "|invalid QR login now-ms timestamp"
              (not (and (finite-timestamp? ttl-ms) (> ttl-ms 0) (<= ttl-ms 600000)))
                Result :err "|QR login ttl-ms must be between 1 and 600000"
              (not (finite-timestamp? (+ now-ms ttl-ms)))
                Result :err "|invalid QR login expiration timestamp"
              true $ match (&secure-random-bytes Result 12 "|secure-random-bytes failed")
                (:err msg) (Result :err msg)
                (:ok nonce12)
                  let
                      payload $ JsonValue :object $ {}
                        |u $ JsonValue :string username
                        |p $ JsonValue :string |qr_login
                        |exp $ JsonValue :number $ + now-ms ttl-ms
                      plaintext $ .to-utf8-bytes $ .to-json payload
                      aad $ .to-utf8-bytes |calcit.web.qr_login
                    match (chacha20-poly1305-seal key32 nonce12 aad plaintext)
                      (:err msg) (Result :err msg)
                      (:ok ciphertext)
                        Result :ok $ str (buffer->base64url nonce12) |. $ buffer->base64url ciphertext
          :schema $ quote $ Fn Buffer String Number Number
            -> $ Result String String
            :features :io
          :tests $ []
            %{} 'TestEntry (:name |qr-login-issue-validation)
              :code $ quote $ let
                  key32 $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  short-key $ .to-utf8-bytes |too-short
                assert= true $ .err? $ calcit.web.auth/issue-qr-login-token short-key |alice 1000 120000
                assert= true $ .err? $ calcit.web.auth/issue-qr-login-token key32 | 1000 120000
                assert= true $ .err? $ calcit.web.auth/issue-qr-login-token key32 |alice 1000 0
                assert= true $ .err? $ calcit.web.auth/issue-qr-login-token key32 |alice 1000 -1
                assert= true $ .err? $ calcit.web.auth/issue-qr-login-token key32 |alice 1000 600001
              :tags $ #{} :pure
            %{} 'TestEntry (:name |qr-login-issue-and-roundtrip)
              :code $ quote $ let
                  key32 $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                match (calcit.web.auth/issue-qr-login-token key32 |alice 1700000000000 120000)
                  (:err e) (raise e)
                  (:ok tok)
                    do
                      assert= 2 $ .len $ .split tok |.
                      assert= false $ .includes? tok |+
                      assert= false $ .includes? tok |/
                      assert= false $ .includes? tok |=
                      assert= (Result :ok |alice) (calcit.web.auth/verify-qr-login-token key32 tok 1700000000000)
                      assert= (Result :ok |alice) (calcit.web.auth/verify-qr-login-token key32 tok 1700000120000)
                      assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 tok 1700000120001
              :tags $ #{} :crypto
        'json->principal $ %{} 'CodeEntry
          :doc "|Strictly decode AuthPrincipal claims from JsonValue."
          :code $ quote $ defn json->principal (doc)
            match doc
              (:object obj)
                match (.get obj |sub)
                  (:some sub-jv)
                    match sub-jv
                      (:string sub)
                        if (.empty? sub) (Result :err "|invalid 'sub' claim: subject cannot be empty")
                          match (.get obj |roles)
                            (:some roles-jv)
                              match roles-jv
                                (:array raw-roles)
                                  match
                                    decode-json-roles-loop raw-roles 0 (.len raw-roles) ([])
                                    (:err e) (Result :err e)
                                    (:ok roles)
                                      match (.get obj |iat_ms)
                                        (:some iat-jv)
                                          match iat-jv
                                            (:number iat)
                                              if
                                                not $ finite-timestamp? iat
                                                Result :err "|invalid 'iat_ms' claim"
                                                match (.get obj |exp_ms)
                                                  (:some exp-jv)
                                                    match exp-jv
                                                      (:number exp)
                                                        if
                                                          not $ finite-timestamp? exp
                                                          Result :err "|invalid 'exp_ms' claim"
                                                          match (.get obj |sid)
                                                            (:some sid-jv)
                                                              match sid-jv
                                                                (:string sid)
                                                                  Result :ok $ AuthPrincipal :subject sub :roles roles :issued-at-ms iat :expires-at-ms exp :session-id sid
                                                                _ $ Result :err "|invalid 'sid' claim: expected string"
                                                            (:none) (Result :err "|missing 'sid' claim")
                                                      _ $ Result :err "|invalid 'exp_ms' claim: expected number"
                                                  (:none) (Result :err "|missing 'exp_ms' claim")
                                            _ $ Result :err "|invalid 'iat_ms' claim: expected number"
                                        (:none) (Result :err "|missing 'iat_ms' claim")
                                _ $ Result :err "|invalid 'roles' claim: expected array"
                            (:none) (Result :err "|missing 'roles' claim")
                      _ $ Result :err "|invalid 'sub' claim: expected string"
                  (:none) (Result :err "|missing 'sub' claim")
              _ $ Result :err "|expected JSON object for AuthPrincipal claims"
          :schema $ quote $ Fn JsonValue
            -> $ Result AuthPrincipal String
          :tags $ #{} :internal
        'open-session $ %{} 'CodeEntry
          :doc "|Decrypt and authenticate a ChaCha20-Poly1305 session token with cookie-name AAD and verify expires-at-ms > now-ms."
          :code $ quote $ defn open-session (key32 cookie-name token now-ms)
            cond
                not $ = (.len key32) 32
                Result :err "|ChaCha20-Poly1305 session key must be 32 bytes"
              (.empty? cookie-name) (Result :err "|session cookie-name AAD cannot be empty")
              true $ let
                  parts $ .split token |.
                if
                  not $ = (.len parts) 2
                  Result :err "|invalid session token format: expected <nonce>.<ciphertext>"
                  let
                      nonce-b64 $ .unwrap-or (.get parts 0) |
                      ct-b64 $ .unwrap-or (.get parts 1) |
                    if
                      or (.empty? nonce-b64) (.empty? ct-b64)
                      Result :err "|invalid session token format: empty segment"
                      match (base64url->buffer nonce-b64)
                        (:err msg)
                          Result :err $ str "|invalid session nonce encoding: " msg
                        (:ok nonce12)
                          if
                            not $ = (.len nonce12) 12
                            Result :err "|invalid session nonce length: expected 12 bytes"
                            match (base64url->buffer ct-b64)
                              (:err msg)
                                Result :err $ str "|invalid session ciphertext encoding: " msg
                              (:ok ciphertext)
                                match
                                  chacha20-poly1305-open key32 nonce12 (.to-utf8-bytes cookie-name) ciphertext
                                  (:err msg) (Result :err msg)
                                  (:ok plain-buf)
                                    match (.to-utf8 plain-buf)
                                      (:err msg) (Result :err msg)
                                      (:ok plain-text)
                                        match (json:parse plain-text)
                                          (:err msg) (Result :err msg)
                                          (:ok doc)
                                            match (json->principal doc)
                                              (:err msg) (Result :err msg)
                                              (:ok principal)
                                                if
                                                  > (:expires-at-ms principal) now-ms
                                                  Result :ok principal
                                                  Result :err "|session has expired"
          :schema $ quote $ Fn Buffer String String Number
            -> $ Result AuthPrincipal String
        'principal->json $ %{} 'CodeEntry
          :doc "|Serialize AuthPrincipal into canonical JWT / session JsonValue claims."
          :code $ quote $ defn principal->json (p)
            let
                role-items $ .map (:roles p)
                  fn (r)
                    fn-type $ Fn String $ -> JsonValue
                    JsonValue :string r
              JsonValue :object $ {}
                |sub $ JsonValue :string $ :subject p
                |roles $ JsonValue :array role-items
                |iat_ms $ JsonValue :number $ :issued-at-ms p
                |exp_ms $ JsonValue :number $ :expires-at-ms p
                |sid $ JsonValue :string $ :session-id p
          :schema $ quote $ Fn AuthPrincipal (-> JsonValue)
          :tags $ #{} :internal
        'seal-session $ %{} 'CodeEntry
          :doc "|Encrypt AuthPrincipal into <b64url(nonce12)>.<b64url(ciphertext)> with 12 random nonce bytes and cookie-name AAD."
          :code $ quote $ defn seal-session (key32 cookie-name principal)
            match (&secure-random-bytes Result 12 "|secure-random-bytes failed")
              (:err msg) (Result :err msg)
              (:ok nonce12) (seal-session-with-nonce key32 nonce12 cookie-name principal)
          :schema $ quote $ Fn Buffer String AuthPrincipal
            -> $ Result String String
            :features :io
        'seal-session-with-nonce $ %{} 'CodeEntry
          :doc "|Encrypt AuthPrincipal with ChaCha20-Poly1305 using explicit 12-byte nonce and cookie-name UTF-8 bytes as AAD."
          :code $ quote $ defn seal-session-with-nonce (key32 nonce12 cookie-name principal)
            cond
                not $ = (.len key32) 32
                Result :err "|ChaCha20-Poly1305 session key must be 32 bytes"
              (not (= (.len nonce12) 12))
                Result :err "|ChaCha20-Poly1305 session nonce must be 12 bytes"
              (.empty? cookie-name) (Result :err "|session cookie-name AAD cannot be empty")
              true $ let
                  plaintext $ .to-utf8-bytes $ .to-json (principal->json principal)
                  aad $ .to-utf8-bytes cookie-name
                match (chacha20-poly1305-seal key32 nonce12 aad plaintext)
                  (:err msg) (Result :err msg)
                  (:ok ciphertext)
                    Result :ok $ str (buffer->base64url nonce12) |. $ buffer->base64url ciphertext
          :schema $ quote $ Fn Buffer Buffer String AuthPrincipal
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |chacha20-aad-session)
            :code $ quote $ let
                key32 $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                nonce12 $ .to-utf8-bytes |unique-nonce
                p $ calcit.web.auth/AuthPrincipal :subject |u2 :roles ([] |user) :issued-at-ms 1000 :expires-at-ms 5000 :session-id |s2
              match (calcit.web.auth/seal-session-with-nonce key32 nonce12 |cw_session p)
                (:err e) (raise e)
                (:ok tok)
                  do
                    assert= (Result :ok p) (calcit.web.auth/open-session key32 |cw_session tok 2000)
                    assert= true $ .err? $ calcit.web.auth/open-session key32 |wrong_aad tok 2000
                    assert= true $ .err? $ calcit.web.auth/open-session key32 |cw_session tok 5000
            :tags $ #{} :crypto
        'sign-jwt-eddsa $ %{} 'CodeEntry
          :doc "|Sign an AuthPrincipal as a compact EdDSA (Ed25519) JWT using a 32-byte secret seed."
          :code $ quote $ defn sign-jwt-eddsa (seed32 principal)
            let
                header-b64 $ encode-jwt-header |EdDSA
                payload-b64 $ base64url-encode $ .to-json (principal->json principal)
                signing-input $ str header-b64 |. payload-b64
              match
                ed25519-sign seed32 $ .to-utf8-bytes signing-input
                (:err msg) (Result :err msg)
                (:ok sig64)
                  Result :ok $ str signing-input |. $ buffer->base64url sig64
          :schema $ quote $ Fn Buffer AuthPrincipal
            -> $ Result String String
        'sign-jwt-hs256 $ %{} 'CodeEntry
          :doc "|Sign an AuthPrincipal as a compact HS256 JWT using HMAC-SHA256."
          :code $ quote $ defn sign-jwt-hs256 (secret principal)
            if
              = (.len secret) 0
              Result :err "|JWT HS256 secret cannot be empty"
              let
                  header-b64 $ encode-jwt-header |HS256
                  payload-b64 $ base64url-encode $ .to-json (principal->json principal)
                  signing-input $ str header-b64 |. payload-b64
                  mac $ hmac-sha256 secret $ .to-utf8-bytes signing-input
                Result :ok $ str signing-input |. $ buffer->base64url mac
          :schema $ quote $ Fn Buffer AuthPrincipal
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |hs256-roundtrip-and-expiry)
            :code $ quote $ let
                secret $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                p $ calcit.web.auth/AuthPrincipal :subject |u1 :roles ([] |admin) :issued-at-ms 1000 :expires-at-ms 5000 :session-id |s1
              match (calcit.web.auth/sign-jwt-hs256 secret p)
                (:err e) (raise e)
                (:ok jwt)
                  do
                    assert= (Result :ok p) (calcit.web.auth/verify-jwt-hs256 secret jwt 2000)
                    assert= true $ .err? $ calcit.web.auth/verify-jwt-hs256 secret jwt 5000
            :tags $ #{} :crypto
        'split-jwt-parts $ %{} 'CodeEntry
          :doc "|Split a compact JWS string into [header, payload, signature]."
          :code $ quote $ defn split-jwt-parts (token)
            let
                parts $ .split token |.
              if
                not $ = (.len parts) 3
                Result :err "|invalid JWT format: expected 3 dot-separated segments"
                let
                    h $ .unwrap-or (.get parts 0) |
                    p $ .unwrap-or (.get parts 1) |
                    s $ .unwrap-or (.get parts 2) |
                  if
                    or (.empty? h) (.empty? p) (.empty? s)
                    Result :err "|invalid JWT format: empty segment"
                    Result :ok parts
          :schema $ quote $ Fn String
            -> $ Result (List String) String
          :tags $ #{} :internal
        'verify-jwt-eddsa $ %{} 'CodeEntry
          :doc "|Verify an EdDSA (Ed25519) JWT against a 32-byte public key and check expires-at-ms > now-ms."
          :code $ quote $ defn verify-jwt-eddsa (pubkey32 token now-ms)
            match (split-jwt-parts token)
              (:err msg) (Result :err msg)
              (:ok parts)
                let
                    header-b64 $ .unwrap-or (.get parts 0) |
                    payload-b64 $ .unwrap-or (.get parts 1) |
                    sig-b64 $ .unwrap-or (.get parts 2) |
                  match (verify-jwt-header-alg header-b64 |EdDSA)
                    (:err msg) (Result :err msg)
                    (:ok _)
                      match (base64url->buffer sig-b64)
                        (:err msg)
                          Result :err $ str "|invalid JWT signature encoding: " msg
                        (:ok sig64)
                          let
                              signing-input $ str header-b64 |. payload-b64
                            match
                              ed25519-verify pubkey32 (.to-utf8-bytes signing-input) sig64
                              (:err msg) (Result :err msg)
                              (:ok valid?)
                                if valid? (decode-and-check-principal payload-b64 now-ms) (Result :err "|invalid JWT EdDSA signature")
          :schema $ quote $ Fn Buffer String Number
            -> $ Result AuthPrincipal String
        'verify-jwt-header-alg $ %{} 'CodeEntry
          :doc "|Verify that JWT JOSE header explicitly declares expected-alg (defending against alg confusion)."
          :code $ quote $ defn verify-jwt-header-alg (header-b64 expected-alg)
            match (base64url-decode header-b64)
              (:err msg)
                Result :err $ str "|invalid JWT header encoding: " msg
              (:ok hdr-text)
                match (json:parse hdr-text)
                  (:err msg)
                    Result :err $ str "|invalid JWT header JSON: " msg
                  (:ok doc)
                    match doc
                      (:object obj)
                        match (.get obj |alg)
                          (:some alg-jv)
                            match alg-jv
                              (:string alg)
                                if
                                  not $ = alg expected-alg
                                  Result :err $ str "|JWT alg mismatch: expected " expected-alg "|, got " alg
                                  match (.get obj |typ)
                                    (:none) (Result :ok &unit)
                                    (:some typ-jv)
                                      match typ-jv
                                        (:string typ)
                                          if
                                            or (= typ |JWT) (= typ |jwt)
                                            Result :ok &unit
                                            Result :err $ str "|unsupported JWT typ: " typ
                                        _ $ Result :err "|invalid JWT 'typ' header"
                              _ $ Result :err "|invalid JWT 'alg' header"
                          (:none) (Result :err "|missing JWT 'alg' header")
                      _ $ Result :err "|JWT header must be a JSON object"
          :schema $ quote $ Fn String String
            -> $ Result Unit String
          :tags $ #{} :internal
        'verify-jwt-hs256 $ %{} 'CodeEntry
          :doc "|Verify an HS256 JWT in constant time and check expires-at-ms > now-ms."
          :code $ quote $ defn verify-jwt-hs256 (secret token now-ms)
            if
              = (.len secret) 0
              Result :err "|JWT HS256 secret cannot be empty"
              match (split-jwt-parts token)
                (:err msg) (Result :err msg)
                (:ok parts)
                  let
                      header-b64 $ .unwrap-or (.get parts 0) |
                      payload-b64 $ .unwrap-or (.get parts 1) |
                      sig-b64 $ .unwrap-or (.get parts 2) |
                    match (verify-jwt-header-alg header-b64 |HS256)
                      (:err msg) (Result :err msg)
                      (:ok _)
                        match (base64url->buffer sig-b64)
                          (:err msg)
                            Result :err $ str "|invalid JWT signature encoding: " msg
                          (:ok sig-buf)
                            let
                                signing-input $ str header-b64 |. payload-b64
                              if
                                and
                                  = (.len sig-buf) 32
                                  hmac-sha256-verify secret (.to-utf8-bytes signing-input) sig-buf
                                decode-and-check-principal payload-b64 now-ms
                                Result :err "|invalid JWT HS256 signature"
          :schema $ quote $ Fn Buffer String Number
            -> $ Result AuthPrincipal String
        'verify-password $ %{} 'CodeEntry
          :doc "|Verify a UTF-8 password against an Argon2id PHC string in constant time."
          :code $ quote $ defn verify-password (password phc-hash)
            argon2id-verify (.to-utf8-bytes password) phc-hash
          :schema $ quote $ Fn String String
            -> $ Result Bool String
        'verify-qr-login-token $ %{} 'CodeEntry
          :doc "|Decrypt and verify a short-lived ChaCha20-Poly1305 QR login token, checking purpose, non-empty username, and now-ms <= exp."
          :code $ quote $ defn verify-qr-login-token (key32 token now-ms)
            cond
                not $ = (.len key32) 32
                Result :err "|ChaCha20-Poly1305 QR login key must be 32 bytes"
              (not (finite-timestamp? now-ms))
                Result :err "|invalid QR login now-ms timestamp"
              true $ let
                  parts $ .split token |.
                if
                  not $ = (.len parts) 2
                  Result :err "|invalid QR login token format: expected <nonce>.<ciphertext>"
                  let
                      nonce-b64 $ .unwrap-or (.get parts 0) |
                      ct-b64 $ .unwrap-or (.get parts 1) |
                    if
                      or (.empty? nonce-b64) (.empty? ct-b64)
                      Result :err "|invalid QR login token format: empty segment"
                      match (base64url->buffer nonce-b64)
                        (:err msg)
                          Result :err $ str "|invalid QR login nonce encoding: " msg
                        (:ok nonce12)
                          if
                            not $ = (.len nonce12) 12
                            Result :err "|invalid QR login nonce length: expected 12 bytes"
                            match (base64url->buffer ct-b64)
                              (:err msg)
                                Result :err $ str "|invalid QR login ciphertext encoding: " msg
                              (:ok ciphertext)
                                match
                                  chacha20-poly1305-open key32 nonce12 (.to-utf8-bytes |calcit.web.qr_login) ciphertext
                                  (:err msg)
                                    Result :err $ str "|QR login token authentication failed: " msg
                                  (:ok plain-buf)
                                    match (.to-utf8 plain-buf)
                                      (:err msg)
                                        Result :err $ str "|invalid QR login payload UTF-8: " msg
                                      (:ok plain-text)
                                        match (json:parse plain-text)
                                          (:err msg)
                                            Result :err $ str "|invalid QR login payload JSON: " msg
                                          (:ok doc) (decode-qr-login-payload doc now-ms)
          :schema $ quote $ Fn Buffer String Number
            -> $ Result String String
          :tests $ []
            %{} 'TestEntry (:name |qr-login-verify-validation)
              :code $ quote $ let
                  key32 $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  short-key $ .to-utf8-bytes |short
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token short-key |a.b 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |no-dot-token 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |a.b.c 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |.abc 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |abc. 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |+/=.abc 1000
                assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 |AAAA.AAAA 1000
              :tags $ #{} :pure
            %{} 'TestEntry (:name |qr-login-verify-security)
              :code $ quote $ let
                  key32 $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  wrong-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                  principal $ calcit.web.auth/AuthPrincipal :subject |alice :roles ([] |user) :issued-at-ms 1000 :expires-at-ms 999999 :session-id |s1
                match (calcit.web.auth/issue-qr-login-token key32 |alice 1000 120000)
                  (:err e) (raise e)
                  (:ok tok)
                    do
                      assert= (Result :ok |alice) (calcit.web.auth/verify-qr-login-token key32 tok 60000)
                      assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 tok 121001
                      assert= true $ .err? $ calcit.web.auth/verify-qr-login-token wrong-key tok 60000
                      assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 (str tok |A) 60000
                      assert= true $ .err? $ calcit.web.auth/open-session key32 |cw_session tok 60000
                match (calcit.web.auth/seal-session key32 |cw_session principal)
                  (:err e) (raise e)
                  (:ok session-tok)
                    assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 session-tok 60000
                match (calcit.web.auth/seal-session key32 |calcit.web.qr_login principal)
                  (:err e) (raise e)
                  (:ok wrong-purpose-tok)
                    assert= true $ .err? $ calcit.web.auth/verify-qr-login-token key32 wrong-purpose-tok 60000
              :tags $ #{} :crypto
        'verify-shared-secret $ %{} 'CodeEntry
          :doc "|Verify a cron or internal webhook shared secret in constant time, rejecting empty expected or provided secrets."
          :code $ quote $ defn verify-shared-secret (expected-secret provided-secret)
            if
              or (.empty? expected-secret) (.empty? provided-secret)
              , false $ constant-time-eq-text expected-secret provided-secret
          :schema $ quote $ Fn String String (-> Bool)
          :tests $ [] $ %{} 'TestEntry (:name |constant-time-and-non-empty)
            :code $ quote $ do
              assert= true $ calcit.web.auth/verify-shared-secret |secret-abc |secret-abc
              assert= false $ calcit.web.auth/verify-shared-secret |secret-abc |secret-abd
              assert= false $ calcit.web.auth/verify-shared-secret | |
              assert= false $ calcit.web.auth/verify-shared-secret | |secret-abc
            :tags $ #{} :crypto
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.auth $ :require
          calcit.std.crypto.wit :refer $ argon2id-hash argon2id-verify hmac-sha256 hmac-sha256-verify constant-time-eq-text ed25519-public-key ed25519-sign ed25519-verify chacha20-poly1305-seal chacha20-poly1305-open
          calcit.std.encoding :refer $ base64url-encode base64url-decode base64url-encode-bytes base64url-decode-bytes hex-encode-bytes hex-decode-bytes
    'calcit.web.auth-routes $ %{} 'FileEntry
      :defs $ {}
        'AuthRoutesConfig $ %{} 'CodeEntry
          :doc "|Configuration for reusable authentication and QR login routes."
          :code $ quote $ defstruct AuthRoutesConfig (:jwt-secret Buffer) (:session-key Buffer) (:cookie-name String) (:cookie-secure? Bool) (:session-ttl-sec Number)
            :invite-code $ Option String
            :qr-ttl-sec Number
          :schema $ quote StructDef
        'AuthUserRecord $ %{} 'CodeEntry
          :doc "|Persisted user record required by reusable auth route handlers."
          :code $ quote $ defstruct AuthUserRecord (:id Number) (:username String) (:nickname String) (:password-hash String) (:created-at-ms Number)
          :schema $ quote StructDef
        'auth-user->public-json $ %{} 'CodeEntry
          :doc "|Project an AuthUserRecord into its public JSON object without password hash."
          :code $ quote $ defn auth-user->public-json (user)
            JsonValue :object $ {}
              |id $ JsonValue :number $ :id user
              |username $ JsonValue :string $ :username user
              |nickname $ JsonValue :string $ :nickname user
          :schema $ quote $ Fn AuthUserRecord (-> JsonValue)
        'default-auth-routes-config $ %{} 'CodeEntry
          :doc "|Construct an AuthRoutesConfig with standard 30-day session TTL and 120-second QR token TTL."
          :code $ quote $ defn default-auth-routes-config (jwt-secret session-key cookie-name cookie-secure? invite-code)
            AuthRoutesConfig :jwt-secret jwt-secret :session-key session-key :cookie-name cookie-name :cookie-secure? cookie-secure? :session-ttl-sec 2592000 :invite-code invite-code :qr-ttl-sec 120
          :schema $ quote $ Fn Buffer Buffer String Bool (Option String) (-> AuthRoutesConfig)
        'effective-qr-ttl-sec $ %{} 'CodeEntry
          :doc "|Return positive QR login token TTL in seconds, defaulting to 120."
          :code $ quote $ defn effective-qr-ttl-sec (cfg)
            if
              > (:qr-ttl-sec cfg) 0
              :qr-ttl-sec cfg
              , 120
          :schema $ quote $ Fn AuthRoutesConfig (-> Number)
          :tags $ #{} :internal
        'has-whitespace-loop $ %{} 'CodeEntry
          :doc "|Check whether a string contains ASCII whitespace."
          :code $ quote $ defn has-whitespace-loop (s i n)
            if (>= i n) false $ match (.get s i)
              (:none) false
              (:some ch)
                if
                  or (= ch "| ")
                    or (= ch "|\t")
                      or (= ch "|\n") (= ch "|")
                  , true $ recur s (+ i 1) n
          :schema $ quote $ Fn String Number Number (-> Bool)
          :tags $ #{} :internal
        'issue-auth-response $ %{} 'CodeEntry
          :doc "|Issue HS256 JWT, encrypted session Set-Cookie header, and public user JSON response."
          :code $ quote $ defn issue-auth-response (cfg ctx status user)
            let
                now-ms $ unix-time-ms
                ttl-ms $ * (:session-ttl-sec cfg) 1000
                principal $ AuthPrincipal :subject (:username user) :roles ([] |user) :issued-at-ms now-ms :expires-at-ms (+ now-ms ttl-ms) :session-id $ :request-id ctx
              let?
                  jwt $ map-err->api-error
                    sign-jwt-hs256 (:jwt-secret cfg) principal
                    fn (msg)
                      fn-type $ Fn String $ -> ApiError
                      internal-error $ str "|JWT signing error: " msg
                  sealed-sid $ map-err->api-error
                    seal-session (:session-key cfg) (:cookie-name cfg) principal
                    fn (msg)
                      fn-type $ Fn String $ -> ApiError
                      internal-error $ str "|session seal error: " msg
                let
                    cookie-hdr $ set-cookie-header (:cookie-name cfg) sealed-sid $ session-cookie-spec cfg
                    payload $ JsonValue :object $ {}
                      |ok $ JsonValue :bool true
                      |token $ JsonValue :string jwt
                      |user $ auth-user->public-json user
                  Result :ok $ with-header (json-response status payload) (:name cookie-hdr) (:value cookie-hdr)
          :schema $ quote $ Fn AuthRoutesConfig WebContext UInt16 AuthUserRecord
            -> $ Result HttpResponse ApiError
            :features :io
          :tags $ #{} :internal
        'make-auth-routes $ %{} 'CodeEntry
          :doc "|Build reusable authentication and QR login routes: POST /api/auth/register, POST /api/auth/login, POST /api/auth/logout, GET /api/auth/me, POST /api/auth/qr-token, and POST /api/auth/qr-exchange."
          :code $ quote $ defn make-auth-routes (cfg find-by-username create-user)
            let
                auth-mw $ bearer-or-cookie-auth-middleware (:jwt-secret cfg) (:session-key cfg) (:cookie-name cfg)
                public-routes $ []
                  Route :method (HttpMethod :post) :pattern |/api/auth/register :handler $ make-register-handler cfg create-user
                  Route :method (HttpMethod :post) :pattern |/api/auth/login :handler $ make-login-handler cfg find-by-username
                  Route :method (HttpMethod :post) :pattern |/api/auth/logout :handler $ make-logout-handler cfg
                  Route :method (HttpMethod :post) :pattern |/api/auth/qr-exchange :handler $ make-qr-exchange-handler cfg find-by-username
                authed-routes $ wrap-routes ([] auth-mw)
                  []
                    Route :method (HttpMethod :get) :pattern |/api/auth/me :handler $ make-me-handler find-by-username
                    Route :method (HttpMethod :post) :pattern |/api/auth/qr-token :handler $ make-qr-token-handler cfg
              .concat public-routes authed-routes
          :schema $ quote $ Fn AuthRoutesConfig
            Fn String String
              -> $ Result (Option AuthUserRecord) ApiError
              :features :io
            Fn String String String String Number
              -> $ Result AuthUserRecord ApiError
              :features :io
            -> $ List Route
          :tests $ []
            %{} 'TestEntry (:name |register-invite-gate-and-success)
              :code $ quote $ let
                  jwt-secret $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  sess-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                  find-none $ fn (_req-id _username)
                    fn-type $ Fn String String
                      -> $ Result (Option AuthUserRecord) ApiError
                      :features :io
                    Result :ok None
                  create-ok $ fn (_req-id username nickname phc now-ms)
                    fn-type $ Fn String String String String Number
                      -> $ Result AuthUserRecord ApiError
                      :features :io
                    Result :ok $ calcit.web.auth-routes/AuthUserRecord :id 1 :username username :nickname nickname :password-hash phc :created-at-ms now-ms
                  closed-cfg $ calcit.web.auth-routes/default-auth-routes-config jwt-secret sess-key |test_sid true None
                  open-cfg $ calcit.web.auth-routes/default-auth-routes-config jwt-secret sess-key |test_sid true $ Some |invite-42
                  closed-routes $ calcit.web.auth-routes/make-auth-routes closed-cfg find-none create-ok
                  open-routes $ calcit.web.auth-routes/make-auth-routes open-cfg find-none create-ok
                  mk-reg-req $ fn (invite)
                    fn-type $ Fn String $ -> HttpRequest
                    HttpRequest :method (HttpMethod :post) :path |/api/auth/register :headers
                      [] $ calcit.web.http/make-header |content-type |application/json
                      , :body $ HttpBody :text $ .to-json
                        JsonValue :object $ {}
                          |invite_code $ JsonValue :string invite
                          |username $ JsonValue :string "| alice "
                          |password $ JsonValue :string |password123
                          |nickname $ JsonValue :string |Alice
                  closed-resp $ .unwrap $ calcit.web.router/serve-http ([]) closed-routes (mk-reg-req |invite-42)
                  wrong-resp $ .unwrap $ calcit.web.router/serve-http ([]) open-routes (mk-reg-req |wrong-code)
                  ok-resp $ .unwrap $ calcit.web.router/serve-http ([]) open-routes (mk-reg-req |invite-42)
                  cookie-opt $ .foldl (:headers ok-resp) None $ fn (acc h)
                    if
                      = (:name h) |Set-Cookie
                      Some $ :value h
                      , acc
                  body-text $ match (:body ok-resp)
                    (:text t) t
                    (:bytes _b) |
                    (:empty) |
                  doc $ .unwrap $ json:parse body-text
                  obj $ .unwrap $ calcit.web.http/require-json-object doc
                  tok $ .unwrap $ calcit.web.http/json-req-str obj |token
                assert= (assert-type 403 UInt16) (:status closed-resp)
                assert= (assert-type 403 UInt16) (:status wrong-resp)
                assert= (assert-type 201 UInt16) (:status ok-resp)
                assert= true $ .some? cookie-opt
                assert= true $ .includes? (.unwrap cookie-opt) |test_sid=
                assert= true $ .includes? (.unwrap cookie-opt) |HttpOnly
                assert= true $ .ok? $ calcit.web.auth/verify-jwt-hs256 jwt-secret tok (unix-time-ms)
              :tags $ #{} :crypto :io
            %{} 'TestEntry (:name |login-me-and-logout)
              :code $ quote $ let
                  jwt-secret $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  sess-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                  phc $ .unwrap $ calcit.web.auth/hash-password |password123
                  alice $ calcit.web.auth-routes/AuthUserRecord :id 7 :username |alice :nickname |Alice :password-hash phc :created-at-ms 1700000000000
                  find-user $ fn (_req-id username)
                    fn-type $ Fn String String
                      -> $ Result (Option AuthUserRecord) ApiError
                      :features :io
                    if (= username |alice)
                      Result :ok $ Some alice
                      Result :ok None
                  create-unused $ fn (_req-id username nickname pw-phc now-ms)
                    fn-type $ Fn String String String String Number
                      -> $ Result AuthUserRecord ApiError
                      :features :io
                    Result :ok $ calcit.web.auth-routes/AuthUserRecord :id 8 :username username :nickname nickname :password-hash pw-phc :created-at-ms now-ms
                  cfg $ calcit.web.auth-routes/default-auth-routes-config jwt-secret sess-key |test_sid false None
                  routes $ calcit.web.auth-routes/make-auth-routes cfg find-user create-unused
                  bad-login-req $ HttpRequest :method (HttpMethod :post) :path |/api/auth/login :headers
                    [] $ calcit.web.http/make-header |content-type |application/json
                    , :body $ HttpBody :text
                      .to-json $ JsonValue :object $ {}
                        |username $ JsonValue :string |alice
                        |password $ JsonValue :string |wrongpass99
                  ok-login-req $ HttpRequest :method (HttpMethod :post) :path |/api/auth/login :headers
                    [] $ calcit.web.http/make-header |content-type |application/json
                    , :body $ HttpBody :text
                      .to-json $ JsonValue :object $ {}
                        |username $ JsonValue :string |alice
                        |password $ JsonValue :string |password123
                  bad-login-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes bad-login-req
                  ok-login-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes ok-login-req
                  login-text $ match (:body ok-login-resp)
                    (:text t) t
                    (:bytes _b) |
                    (:empty) |
                  login-obj $ .unwrap $ calcit.web.http/require-json-object
                    .unwrap $ json:parse login-text
                  jwt $ .unwrap $ calcit.web.http/json-req-str login-obj |token
                  unauth-me-req $ HttpRequest :method (HttpMethod :get) :path |/api/auth/me :headers ([]) :body $ HttpBody :empty
                  auth-me-req $ HttpRequest :method (HttpMethod :get) :path |/api/auth/me :headers
                    [] $ calcit.web.http/make-header |Authorization $ str "|Bearer " jwt
                    , :body $ HttpBody :empty
                  unauth-me-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes unauth-me-req
                  auth-me-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes auth-me-req
                  logout-req $ HttpRequest :method (HttpMethod :post) :path |/api/auth/logout :headers ([]) :body $ HttpBody :empty
                  logout-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes logout-req
                  logout-cookie $ .foldl (:headers logout-resp) None $ fn (acc h)
                    if
                      = (:name h) |Set-Cookie
                      Some $ :value h
                      , acc
                assert= (assert-type 401 UInt16) (:status bad-login-resp)
                assert= (assert-type 200 UInt16) (:status ok-login-resp)
                assert= (assert-type 401 UInt16) (:status unauth-me-resp)
                assert= (assert-type 200 UInt16) (:status auth-me-resp)
                assert= (assert-type 200 UInt16) (:status logout-resp)
                assert= true $ .some? logout-cookie
                assert= true $ .includes? (.unwrap logout-cookie) |Max-Age=0
              :tags $ #{} :crypto :io
            %{} 'TestEntry (:name |qr-token-and-exchange)
              :code $ quote $ let
                  jwt-secret $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  sess-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                  alice $ calcit.web.auth-routes/AuthUserRecord :id 9 :username |alice :nickname |Alice :password-hash |unused :created-at-ms 1700000000000
                  find-alice $ fn (_req-id username)
                    fn-type $ Fn String String
                      -> $ Result (Option AuthUserRecord) ApiError
                      :features :io
                    if (= username |alice)
                      Result :ok $ Some alice
                      Result :ok None
                  find-none $ fn (_req-id _username)
                    fn-type $ Fn String String
                      -> $ Result (Option AuthUserRecord) ApiError
                      :features :io
                    Result :ok None
                  create-unused $ fn (_req-id username nickname pw-phc now-ms)
                    fn-type $ Fn String String String String Number
                      -> $ Result AuthUserRecord ApiError
                      :features :io
                    Result :ok $ calcit.web.auth-routes/AuthUserRecord :id 10 :username username :nickname nickname :password-hash pw-phc :created-at-ms now-ms
                  cfg $ calcit.web.auth-routes/default-auth-routes-config jwt-secret sess-key |test_sid true None
                  routes $ calcit.web.auth-routes/make-auth-routes cfg find-alice create-unused
                  missing-user-routes $ calcit.web.auth-routes/make-auth-routes cfg find-none create-unused
                  now-ms $ unix-time-ms
                  jwt $ .unwrap $ calcit.web.auth/sign-jwt-hs256 jwt-secret
                    calcit.web.auth/AuthPrincipal :subject |alice :roles ([] |user) :issued-at-ms now-ms :expires-at-ms (+ now-ms 60000) :session-id |req-qr
                  qr-req $ HttpRequest :method (HttpMethod :post) :path |/api/auth/qr-token :headers
                    [] $ calcit.web.http/make-header |Authorization $ str "|Bearer " jwt
                    , :body $ HttpBody :empty
                  qr-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes qr-req
                  qr-text $ match (:body qr-resp)
                    (:text t) t
                    (:bytes _b) |
                    (:empty) |
                  qr-obj $ .unwrap $ calcit.web.http/require-json-object
                    .unwrap $ json:parse qr-text
                  qr-tok $ .unwrap $ calcit.web.http/json-req-str qr-obj |token
                  ttl-sec $ .unwrap $ calcit.web.http/json-req-int qr-obj |expires_in_sec
                  mk-exch-req $ fn (tok)
                    fn-type $ Fn String $ -> HttpRequest
                    HttpRequest :method (HttpMethod :post) :path |/api/auth/qr-exchange :headers
                      [] $ calcit.web.http/make-header |content-type |application/json
                      , :body $ HttpBody :text $ .to-json
                        JsonValue :object $ {} $ |token (JsonValue :string tok)
                  exch-ok $ .unwrap $ calcit.web.router/serve-http ([]) routes (mk-exch-req qr-tok)
                  exch-tampered $ .unwrap $ calcit.web.router/serve-http ([]) routes
                    mk-exch-req $ str qr-tok |x
                  exch-missing $ .unwrap $ calcit.web.router/serve-http ([]) missing-user-routes (mk-exch-req qr-tok)
                  exch-cookie $ .foldl (:headers exch-ok) None $ fn (acc h)
                    if
                      = (:name h) |Set-Cookie
                      Some $ :value h
                      , acc
                assert= (assert-type 200 UInt16) (:status qr-resp)
                assert= 120 ttl-sec
                assert= (assert-type 200 UInt16) (:status exch-ok)
                assert= true $ .some? exch-cookie
                assert= (assert-type 401 UInt16) (:status exch-tampered)
                assert= (assert-type 401 UInt16) (:status exch-missing)
              :tags $ #{} :crypto :io
        'make-login-handler $ %{} 'CodeEntry (:doc "|Build POST /api/auth/login handler.")
          :code $ quote $ defn make-login-handler (cfg find-by-username)
            result-handler $ fn (ctx)
              fn-type $ Fn WebContext
                -> $ Result HttpResponse ApiError
                :features :io
              let?
                  doc $ read-json-body (:request ctx) 16384
                  obj $ require-json-object doc
                  raw-username $ json-req-str obj |username
                  username $ or-bad-request $ normalize-username raw-username
                  password $ json-req-str obj |password
                  user-opt $ find-by-username (:request-id ctx) username
                  user $ option-or-err user-opt $ unauthorized "|invalid username or password"
                  valid? $ map-err->api-error
                    verify-password password $ :password-hash user
                    fn (msg)
                      fn-type $ Fn String $ -> ApiError
                      internal-error $ str "|password verification error: " msg
                  _ $ if valid? (Result :ok &unit)
                    Result :err $ unauthorized "|invalid username or password"
                issue-auth-response cfg ctx (assert-type 200 UInt16) user
          :schema $ quote $ Fn AuthRoutesConfig
            Fn String String
              -> $ Result (Option AuthUserRecord) ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'make-logout-handler $ %{} 'CodeEntry (:doc "|Build POST /api/auth/logout handler.")
          :code $ quote $ defn make-logout-handler (cfg)
            fn (ctx)
              fn-type $ Fn WebContext (-> HttpResponse) (:features :io)
              let
                  clr-hdr $ clear-cookie-header (:cookie-name cfg) (session-cookie-spec cfg)
                  body $ JsonValue :object $ {}
                    |ok $ JsonValue :bool true
                    |request_id $ JsonValue :string $ :request-id ctx
                with-header (ok-json body) (:name clr-hdr) (:value clr-hdr)
          :schema $ quote $ Fn AuthRoutesConfig
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'make-me-handler $ %{} 'CodeEntry (:doc "|Build GET /api/auth/me handler.")
          :code $ quote $ defn make-me-handler (find-by-username)
            authed-handler $ fn (ctx principal)
              fn-type $ Fn WebContext AuthPrincipal
                -> $ Result HttpResponse ApiError
                :features :io
              let?
                  user-opt $ find-by-username (:request-id ctx) (:subject principal)
                  user $ option-or-err user-opt $ unauthorized "|user not found"
                Result :ok $ ok-json $ JsonValue :object
                  {}
                    |ok $ JsonValue :bool true
                    |user $ auth-user->public-json user
          :schema $ quote $ Fn
            Fn String String
              -> $ Result (Option AuthUserRecord) ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'make-qr-exchange-handler $ %{} 'CodeEntry (:doc "|Build POST /api/auth/qr-exchange handler.")
          :code $ quote $ defn make-qr-exchange-handler (cfg find-by-username)
            result-handler $ fn (ctx)
              fn-type $ Fn WebContext
                -> $ Result HttpResponse ApiError
                :features :io
              let
                  now-ms $ unix-time-ms
                let?
                    doc $ read-json-body (:request ctx) 16384
                    obj $ require-json-object doc
                    token $ json-req-str obj |token
                    username $ map-err->api-error
                      verify-qr-login-token (:session-key cfg) token now-ms
                      fn (_msg)
                        fn-type $ Fn String $ -> ApiError
                        unauthorized "|invalid or expired QR login token"
                    user-opt $ find-by-username (:request-id ctx) username
                    user $ option-or-err user-opt $ unauthorized "|user not found"
                  issue-auth-response cfg ctx (assert-type 200 UInt16) user
          :schema $ quote $ Fn AuthRoutesConfig
            Fn String String
              -> $ Result (Option AuthUserRecord) ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'make-qr-token-handler $ %{} 'CodeEntry (:doc "|Build POST /api/auth/qr-token handler.")
          :code $ quote $ defn make-qr-token-handler (cfg)
            authed-handler $ fn (ctx principal)
              fn-type $ Fn WebContext AuthPrincipal
                -> $ Result HttpResponse ApiError
                :features :io
              let
                  now-ms $ unix-time-ms
                  ttl-sec $ effective-qr-ttl-sec cfg
                  ttl-ms $ * ttl-sec 1000
                let?
                    tok $ map-err->api-error
                      issue-qr-login-token (:session-key cfg) (:subject principal) now-ms ttl-ms
                      fn (msg)
                        fn-type $ Fn String $ -> ApiError
                        internal-error $ str "|QR login token error: " msg
                  Result :ok $ ok-json $ JsonValue :object
                    {}
                      |ok $ JsonValue :bool true
                      |token $ JsonValue :string tok
                      |expires_in_sec $ JsonValue :number ttl-sec
                      |expires_in $ JsonValue :number ttl-sec
                      |expires_at_ms $ JsonValue :number $ + now-ms ttl-ms
          :schema $ quote $ Fn AuthRoutesConfig
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'make-register-handler $ %{} 'CodeEntry (:doc "|Build POST /api/auth/register handler.")
          :code $ quote $ defn make-register-handler (cfg create-user)
            result-handler $ fn (ctx)
              fn-type $ Fn WebContext
                -> $ Result HttpResponse ApiError
                :features :io
              let?
                  expected-invite $ option-or-err (:invite-code cfg)
                    forbidden "|registration is closed: invite code is not configured"
                  doc $ read-json-body (:request ctx) 16384
                  obj $ require-json-object doc
                  provided-invite $ map-err->api-error (json-req-str obj |invite_code)
                    fn (_)
                      fn-type $ Fn ApiError $ -> ApiError
                      forbidden "|invite_code is required"
                  _ $ if (verify-shared-secret expected-invite provided-invite) (Result :ok &unit)
                    Result :err $ forbidden "|invalid invite_code"
                  raw-username $ json-req-str obj |username
                  username $ or-bad-request $ normalize-username raw-username
                  raw-password $ json-req-str obj |password
                  password $ or-bad-request $ validate-password raw-password
                  raw-nick-str $ json-opt-str obj |nickname |
                let
                    raw-nick $ .trim raw-nick-str "| "
                    nickname $ if (.empty? raw-nick) username raw-nick
                  let?
                      phc $ map-err->api-error (hash-password password)
                        fn (msg)
                          fn-type $ Fn String $ -> ApiError
                          internal-error $ str "|Argon2id error: " msg
                      saved-user $ create-user (:request-id ctx) username nickname phc $ unix-time-ms
                    issue-auth-response cfg ctx (assert-type 201 UInt16) saved-user
          :schema $ quote $ Fn AuthRoutesConfig
            Fn String String String String Number
              -> $ Result AuthUserRecord ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'normalize-username $ %{} 'CodeEntry
          :doc "|Trim and validate a username (2..=32 chars, no ASCII whitespace)."
          :code $ quote $ defn normalize-username (raw)
            let
                trimmed $ .trim raw "| "
                n $ .len trimmed
              cond
                  < n 2
                  Result :err "|username must be at least 2 characters"
                (> n 32) (Result :err "|username must be at most 32 characters")
                (has-whitespace-loop trimmed 0 n) (Result :err "|username cannot contain whitespace")
                true $ Result :ok trimmed
          :schema $ quote $ Fn String
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |validation)
            :code $ quote $ do
              assert= (Result :ok |alice) (calcit.web.auth-routes/normalize-username "| alice ")
              assert= true $ .err? $ calcit.web.auth-routes/normalize-username |a
              assert= true $ .err? $ calcit.web.auth-routes/normalize-username "|bad user"
              assert= true $ .err? $ calcit.web.auth-routes/normalize-username |abcdefghijklmnopqrstuvwxyz1234567
            :tags $ #{} :pure
        'session-cookie-spec $ %{} 'CodeEntry
          :doc "|Build the HttpOnly SameSite=Lax session CookieSpec from AuthRoutesConfig."
          :code $ quote $ defn session-cookie-spec (cfg)
            CookieSpec :path |/ :max-age
              Some $ :session-ttl-sec cfg
              , :http-only true :secure (:cookie-secure? cfg) :same-site $ SameSite :lax
          :schema $ quote $ Fn AuthRoutesConfig (-> CookieSpec)
          :tags $ #{} :internal
        'validate-password $ %{} 'CodeEntry (:doc "|Validate a raw password length (8..=128 chars).")
          :code $ quote $ defn validate-password (raw)
            let
                n $ .len raw
              cond
                  < n 8
                  Result :err "|password must be at least 8 characters"
                (> n 128) (Result :err "|password must be at most 128 characters")
                true $ Result :ok raw
          :schema $ quote $ Fn String
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |length-bounds)
            :code $ quote $ do
              assert= (Result :ok |secret12) (calcit.web.auth-routes/validate-password |secret12)
              assert= true $ .err? $ calcit.web.auth-routes/validate-password |short7
            :tags $ #{} :pure
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.auth-routes $ :require
          calcit.web.http :refer $ ApiError CookieSpec SameSite clear-cookie-header forbidden internal-error json-opt-str json-req-str json-response map-err->api-error ok-json option-or-err or-bad-request read-json-body require-json-object set-cookie-header unauthorized with-header
          calcit.web.auth :refer $ AuthPrincipal hash-password issue-qr-login-token seal-session sign-jwt-hs256 verify-password verify-qr-login-token verify-shared-secret
          calcit.web.router :refer $ Route WebContext authed-handler bearer-or-cookie-auth-middleware result-handler wrap-routes
    'calcit.web.demo $ %{} 'FileEntry
      :defs $ {}
        'demo-cookie-key $ %{} 'CodeEntry
          :doc "|Fixed 32-byte demo ChaCha20-Poly1305 cookie key."
          :code $ quote $ defn demo-cookie-key () (.to-utf8-bytes |0123456789abcdef0123456789abcdef)
          :schema $ quote $ Fn (-> Buffer)
          :tags $ #{} :internal
        'demo-cookie-name $ %{} 'CodeEntry
          :doc "|Cookie name used as ChaCha20-Poly1305 AAD in demo service."
          :code $ quote $ defn demo-cookie-name () |cw_session
          :schema $ quote $ Fn (-> String)
          :tags $ #{} :internal
        'demo-core-routes $ %{} 'CodeEntry
          :doc "|Assemble the buffered HTTP Route table shared by WASI 0.3 command tests and WASI 0.2 HTTP service."
          :code $ quote $ defn demo-core-routes ()
            let
                auth-mw $ bearer-or-cookie-auth-middleware (demo-jwt-secret) (demo-cookie-key) (demo-cookie-name)
                admin-mws $ [] auth-mw $ require-role-middleware |admin
                cron-mw $ cron-secret-middleware |x-cron-secret $ demo-cron-secret
                public-routes $ []
                  Route :method (HttpMethod :get) :pattern |/health :handler handle-health
                  Route :method (HttpMethod :post) :pattern |/auth/login :handler handle-login
                  Route :method (HttpMethod :post) :pattern |/api/upload :handler handle-upload
                  Route :method (HttpMethod :get) :pattern |/api/tasks :handler handle-list-tasks
                  Route :method (HttpMethod :get) :pattern |/api/tasks/:id :handler handle-get-task
                  Route :method (HttpMethod :get) :pattern |/static/*filepath :handler handle-static
                user-routes $ wrap-routes ([] auth-mw)
                  [] $ Route :method (HttpMethod :get) :pattern |/api/me :handler handle-me
                admin-routes $ wrap-routes admin-mws $ []
                  Route :method (HttpMethod :get) :pattern |/api/admin/stats :handler handle-admin-stats
                cron-routes $ [] $ wrap-route cron-mw
                  Route :method (HttpMethod :post) :pattern |/_internal/cron/tick :handler handle-cron-tick
              .concat public-routes user-routes admin-routes cron-routes
          :schema $ quote $ Fn
            -> $ List Route
            :features :io
        'demo-cron-secret $ %{} 'CodeEntry
          :doc "|Shared cron secret for /_internal/cron/tick in demo service."
          :code $ quote $ defn demo-cron-secret () |spin-demo-cron-secret-2026
          :schema $ quote $ Fn (-> String)
          :tags $ #{} :internal
        'demo-jwt-secret $ %{} 'CodeEntry (:doc "|Fixed 32-byte demo HS256 JWT signing secret.")
          :code $ quote $ defn demo-jwt-secret () (.to-utf8-bytes |demo-hs256-jwt-secret-key-32byte)
          :schema $ quote $ Fn (-> Buffer)
          :tags $ #{} :internal
        'demo-middlewares $ %{} 'CodeEntry (:doc "|Global middleware stack for calcit.web.demo.")
          :code $ quote $ defn demo-middlewares ()
            let
                cors-cfg $ CorsConfig :allowed-origins ([] |https://console.calcit.org) :allowed-methods ([] |GET |POST |OPTIONS) :allowed-headers ([] |Authorization |Content-Type |X-Request-Id |X-Cron-Secret) :exposed-headers ([] |X-Request-Id |ETag) :allow-credentials true :max-age-seconds 600
              [] (cors-middleware cors-cfg) security-headers-middleware
          :schema $ quote $ Fn
            -> $ List $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
            :features :io
        'demo-password-phc $ %{} 'CodeEntry
          :doc "|Precomputed Argon2id PHC hash for demo password 'correct-horse-battery-staple'."
          :code $ quote $ defn demo-password-phc () |$argon2id$v=19$m=19456,t=2,p=1$ZGVtby1zYWx0LTE2Ynl0ZQ$Qk8moMnj1V5xYWYjBiP8WGbU5xzmDQD9GEdCHjSSbw8
          :schema $ quote $ Fn (-> String)
          :tags $ #{} :internal
        'demo-routes $ %{} 'CodeEntry
          :doc "|Assemble the full WASI HTTP 0.2 demo Route table including live SSE /api/events."
          :code $ quote $ defn demo-routes ()
            .concat (demo-core-routes)
              [] $ Route :method (HttpMethod :get) :pattern |/api/events :handler handle-events
          :schema $ quote $ Fn
            -> $ List Route
            :features :io
        'handle-admin-stats $ %{} 'CodeEntry (:doc "|GET /api/admin/stats admin-role-only endpoint.")
          :code $ quote $ defn handle-admin-stats (ctx)
            let
                actor $ match (:principal ctx)
                  (:some p) (:subject p)
                  (:none) |unknown
              ok-json $ JsonValue :object $ {}
                |ok $ JsonValue :bool true
                |scope $ JsonValue :string |admin-audit
                |actor $ JsonValue :string actor
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-cron-tick $ %{} 'CodeEntry
          :doc "|POST /_internal/cron/tick cron-secret protected handler."
          :code $ quote $ defn handle-cron-tick (ctx)
            ok-json $ JsonValue :object $ {}
              |ok $ JsonValue :bool true
              |job $ JsonValue :string |cron-tick
              |request_id $ JsonValue :string $ :request-id ctx
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-events $ %{} 'CodeEntry
          :doc "|GET /api/events handler streaming two Server-Sent Events frames over HttpStreamWriter."
          :code $ quote $ defn handle-events (ctx)
            let
                topic $ .unwrap-or
                  query-first (:query ctx) |topic
                  , |system
                ev1 $ sse-event (Some |connected) (Some |evt-1)
                  Some $ assert-type 3000 UInt32
                  .to-json $ JsonValue :object $ {}
                    |status $ JsonValue :string |ready
                    |topic $ JsonValue :string topic
                ev2 $ sse-event (Some |message) (Some |evt-2) None $ .to-json
                  JsonValue :object $ {}
                    |seq $ JsonValue :number 2
                    |topic $ JsonValue :string topic
                extra-hdrs $ [] $ make-header |X-Request-Id (:request-id ctx)
              match
                sse-stream-response! extra-hdrs $ fn (writer)
                  match (sse-write-event! writer ev1)
                    (:err err) (Result :err err)
                    (:ok _) (sse-write-event! writer ev2)
                (:ok resp) resp
                (:err msg)
                  error-response $ with-error-request-id (internal-error msg) (:request-id ctx)
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-get-task $ %{} 'CodeEntry
          :doc "|GET /api/tasks/:id handler demonstrating :param extraction."
          :code $ quote $ defn handle-get-task (ctx)
            let
                task-id $ .unwrap-or (route-param ctx |id) |
              ok-json $ JsonValue :object $ {}
                |ok $ JsonValue :bool true
                |task_id $ JsonValue :string task-id
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-health $ %{} 'CodeEntry
          :doc "|GET /health handler with ETag conditional 304 support via respond-with-etag."
          :code $ quote $ defn handle-health (ctx)
            let
                payload $ JsonValue :object $ {}
                  |ok $ JsonValue :bool true
                  |service $ JsonValue :string |calcit.web.demo
                  |status $ JsonValue :string |healthy
              respond-with-etag (:request ctx) |health-v1 "|application/json; charset=utf-8"
                HttpBody :text $ .to-json payload
                []
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-list-tasks $ %{} 'CodeEntry
          :doc "|GET /api/tasks handler demonstrating UTF-8 query search and pagination."
          :code $ quote $ defn handle-list-tasks (ctx)
            match
              parse-page-params (:query ctx) 10 50
              (:err msg)
                error-response $ with-error-request-id (bad-request msg) (:request-id ctx)
              (:ok pg)
                let
                    q $ .unwrap-or
                      query-first (:query ctx) |q
                      , |
                  ok-json $ JsonValue :object $ {}
                    |ok $ JsonValue :bool true
                    |q $ JsonValue :string q
                    |page $ JsonValue :number $ :page pg
                    |limit $ JsonValue :number $ :limit pg
                    |offset $ JsonValue :number $ :offset pg
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-login $ %{} 'CodeEntry
          :doc "|POST /auth/login handler verifying Argon2id password and issuing both HS256 JWT and ChaCha20-Poly1305 session cookie."
          :code $ quote $ defn handle-login (ctx)
            match
              read-json-body (:request ctx) 4096
              (:err api-err)
                error-response $ with-error-request-id api-err $ :request-id ctx
              (:ok doc)
                match doc
                  (:object obj)
                    match (json-string-field obj |username)
                      (:none)
                        error-response $ with-error-request-id (bad-request "|missing 'username'") (:request-id ctx)
                      (:some username)
                        match (json-string-field obj |password)
                          (:none)
                            error-response $ with-error-request-id (bad-request "|missing 'password'") (:request-id ctx)
                          (:some password)
                            let
                                roles-opt $ cond
                                    = username |admin
                                    Some $ [] |user |admin
                                  (= username |alice)
                                    Some $ [] |user
                                  true None
                              match roles-opt
                                (:none)
                                  error-response $ with-error-request-id (unauthorized "|invalid credentials") (:request-id ctx)
                                (:some roles)
                                  match
                                    verify-password password $ demo-password-phc
                                    (:err msg)
                                      error-response $ with-error-request-id (unauthorized msg) (:request-id ctx)
                                    (:ok ok?)
                                      if (not ok?)
                                        error-response $ with-error-request-id (unauthorized "|invalid credentials") (:request-id ctx)
                                        let
                                            now $ floor $ unix-time-ms
                                            principal $ AuthPrincipal :subject username :roles roles :issued-at-ms now :expires-at-ms (+ now 3600000) :session-id $ :request-id ctx
                                          match
                                            sign-jwt-hs256 (demo-jwt-secret) principal
                                            (:err msg)
                                              error-response $ with-error-request-id (bad-request msg) (:request-id ctx)
                                            (:ok jwt)
                                              match
                                                seal-session (demo-cookie-key) (demo-cookie-name) principal
                                                (:err msg)
                                                  error-response $ with-error-request-id (bad-request msg) (:request-id ctx)
                                                (:ok sealed-cookie)
                                                  let
                                                      cookie-hdr $ set-cookie-header (demo-cookie-name) sealed-cookie $ default-session-cookie-spec
                                                      role-jvs $ .map roles $ fn (r)
                                                        fn-type $ Fn String $ -> JsonValue
                                                        JsonValue :string r
                                                      body-json $ JsonValue :object $ {}
                                                        |ok $ JsonValue :bool true
                                                        |token $ JsonValue :string jwt
                                                        |subject $ JsonValue :string username
                                                        |roles $ JsonValue :array role-jvs
                                                    with-header (ok-json body-json) (:name cookie-hdr) (:value cookie-hdr)
                  _ $ error-response $ with-error-request-id (bad-request "|expected JSON object") (:request-id ctx)
          :schema $ quote $ Fn WebContext (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
        'handle-me $ %{} 'CodeEntry (:doc "|GET /api/me protected identity endpoint.")
          :code $ quote $ defn handle-me (ctx)
            match (:principal ctx)
              (:none)
                error-response $ with-error-request-id (unauthorized |unauthenticated) (:request-id ctx)
              (:some p)
                let
                    role-jvs $ .map (:roles p)
                      fn (r)
                        fn-type $ Fn String $ -> JsonValue
                        JsonValue :string r
                  ok-json $ JsonValue :object $ {}
                    |ok $ JsonValue :bool true
                    |subject $ JsonValue :string $ :subject p
                    |roles $ JsonValue :array role-jvs
                    |session_id $ JsonValue :string $ :session-id p
                    |request_id $ JsonValue :string $ :request-id ctx
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-request $ %{} 'CodeEntry
          :doc "|WASI HTTP incoming-handler entry point for calcit.web.demo."
          :code $ quote $ defn handle-request (req)
            serve-http (demo-middlewares) (demo-routes) req
          :schema $ quote $ Fn HttpRequest
            -> $ Result HttpResponse String
            :features :io
          :tests $ [] $ %{} 'TestEntry (:name |sse-events-endpoint)
            :code $ quote $ let
                req $ HttpRequest :method (HttpMethod :get) :path |/api/events?topic=deploy :headers
                  [] $ calcit.web.http/make-header |X-Request-Id |sse-trace-1
                  , :body $ HttpBody :empty
              match (calcit.web.demo/handle-request req)
                (:err err) (raise err)
                (:ok resp)
                  let
                      body-text $ match (:body resp)
                        (:text s) s
                        _ |
                    assert= 200 $ :status resp
                    assert= true $ .includes? body-text "|event: connected\nid: evt-1\nretry: 3000\n"
                    assert= true $ .includes? body-text "|event: message\nid: evt-2\n"
                    assert= true $ .includes? body-text "|\"topic\":\"deploy\""
            :tags $ #{} :pure
        'handle-static $ %{} 'CodeEntry
          :doc "|GET /static/*filepath handler demonstrating trailing wildcard extraction and mime-type-for-path lookup."
          :code $ quote $ defn handle-static (ctx)
            let
                fp $ .unwrap-or (route-param ctx |filepath) |
              ok-json $ JsonValue :object $ {}
                |ok $ JsonValue :bool true
                |filepath $ JsonValue :string fp
                |mime $ JsonValue :string $ mime-type-for-path fp
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'handle-upload $ %{} 'CodeEntry
          :doc "|POST /api/upload multipart/form-data handler decoding UTF-8 'title' and binary-safe 'file' uploads."
          :code $ quote $ defn handle-upload (ctx)
            match
              read-multipart-body (:request ctx) 262144 $ assert-type 16 UInt32
              (:err api-err)
                error-response $ with-error-request-id api-err $ :request-id ctx
              (:ok parts)
                let
                    title-res $ match (find-part parts |title)
                      (:none) (Result :ok |)
                      (:some tp) (part-text tp)
                  match title-res
                    (:err msg)
                      error-response $ with-error-request-id
                        bad-request $ str "|invalid UTF-8 in 'title' field: " msg
                        :request-id ctx
                    (:ok title)
                      let
                          files $ find-parts parts |file
                          file-jvs $ .map files $ fn (p) (upload-file->json p)
                        ok-json $ JsonValue :object $ {}
                          |ok $ JsonValue :bool true
                          |part_count $ JsonValue :number $ .len parts
                          |title $ JsonValue :string title
                          |files $ JsonValue :array file-jvs
          :schema $ quote $ Fn WebContext (-> HttpResponse)
          :tags $ #{} :internal
        'json-string-field $ %{} 'CodeEntry
          :doc "|Extract an optional String property from a JsonValue object map."
          :code $ quote $ defn json-string-field (obj key)
            match (.get obj key)
              (:some jv)
                match jv
                  (:string s) (Some s)
                  _ None
              (:none) None
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Option String
          :tags $ #{} :internal
        'reload! $ %{} 'CodeEntry (:doc "|No-op reload hook for http-demo entry.")
          :code $ quote $ defn reload! () &unit
          :schema $ quote $ Fn (-> Unit)
        'upload-file->json $ %{} 'CodeEntry
          :doc "|Serialize an uploaded MultipartPart file entry into diagnostic JSON metadata including exact hex bytes for small payloads."
          :code $ quote $ defn upload-file->json (part)
            let
                fname $ .unwrap-or (:filename part) |
                raw-data $ :data part
                byte-len $ .len raw-data
                hex-preview $ if (<= byte-len 256) (buffer->hex raw-data) |
              JsonValue :object $ {}
                |name $ JsonValue :string $ :name part
                |filename $ JsonValue :string fname
                |content_type $ JsonValue :string $ .unwrap-or (:content-type part) |application/octet-stream
                |detected_mime $ JsonValue :string $ mime-type-for-path fname
                |byte_len $ JsonValue :number byte-len
                |hex $ JsonValue :string hex-preview
          :schema $ quote $ Fn MultipartPart (-> JsonValue)
          :tags $ #{} :internal
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.demo $ :require
          calcit.web.http :refer $ bad-request default-session-cookie-spec error-response internal-error make-header mime-type-for-path ok-json parse-page-params query-first read-json-body respond-with-etag set-cookie-header unauthorized with-error-request-id with-header
          calcit.web.auth :refer $ AuthPrincipal buffer->hex seal-session sign-jwt-hs256 verify-password
          calcit.web.multipart :refer $ MultipartPart find-part find-parts part-text read-multipart-body
          calcit.web.router :refer $ CorsConfig Route WebContext bearer-or-cookie-auth-middleware cors-middleware cron-secret-middleware require-role-middleware route-param security-headers-middleware serve-http wrap-route wrap-routes
          calcit.web.sse :refer $ sse-event sse-stream-response! sse-write-event!
    'calcit.web.http $ %{} 'FileEntry
      :defs $ {}
        'ApiError $ %{} 'CodeEntry (:doc "|Structured HTTP API error envelope payload.")
          :code $ quote $ defstruct ApiError (:status UInt16) (:code String) (:message String)
            :request-id $ Option String
          :schema $ quote StructDef
        'CookieSpec $ %{} 'CodeEntry (:doc "|Structured HTTP Set-Cookie attributes.")
          :code $ quote $ defstruct CookieSpec (:path String)
            :max-age $ Option Number
            :http-only Bool
            :secure Bool
            :same-site SameSite
          :schema $ quote StructDef
        'PageParams $ %{} 'CodeEntry
          :doc "|Validated 1-based pagination parameters with computed 0-based offset."
          :code $ quote $ defstruct PageParams (:page Number) (:limit Number) (:offset Number)
          :schema $ quote StructDef
        'RateLimitDecision $ %{} 'CodeEntry
          :doc "|Fixed-window rate-limit evaluation outcome carrying allowance, remaining quota, reset timestamp, retry-after seconds, and updated RateLimitWindow."
          :code $ quote $ defstruct RateLimitDecision (:allowed Bool) (:limit UInt32) (:remaining UInt32) (:reset-at-ms Number) (:retry-after-secs UInt32) (:next-window RateLimitWindow)
          :schema $ quote StructDef
        'RateLimitWindow $ %{} 'CodeEntry
          :doc "|Serializable fixed-window counter state pairing an integer window-id with current request count."
          :code $ quote $ defstruct RateLimitWindow (:window-id Number) (:count UInt32)
          :schema $ quote StructDef
        'SameSite $ %{} 'CodeEntry
          :doc "|Cookie SameSite attribute policy (:lax, :strict, :none)."
          :code $ quote $ defenum SameSite (:lax) (:strict) (:none)
          :schema $ quote EnumDef
        'append-scalar-utf8-bytes $ %{} 'CodeEntry
          :doc "|Encode a Unicode scalar code point into UTF-8 bytes and append to list."
          :code $ quote $ defn append-scalar-utf8-bytes (acc cp)
            cond
                < cp 128
                .append acc cp
              (< cp 2048)
                .append
                  .append acc $ + 192 $ bit-shr cp 6
                  + 128 $ bit-and cp 63
              (< cp 65536)
                .append
                  .append
                    .append acc $ + 224 $ bit-shr cp 12
                    + 128 $ bit-and (bit-shr cp 6) 63
                  + 128 $ bit-and cp 63
              true $ .append
                .append
                  .append
                    .append acc $ + 240 $ bit-shr cp 18
                    + 128 $ bit-and (bit-shr cp 12) 63
                  + 128 $ bit-and (bit-shr cp 6) 63
                + 128 $ bit-and cp 63
          :schema $ quote $ Fn (List Number) Number
            -> $ List Number
          :tags $ #{} :internal
        'ascii-lower $ %{} 'CodeEntry
          :doc "|Convert ASCII uppercase letters A-Z to lowercase a-z without modifying UTF-8 characters."
          :code $ quote $ defn ascii-lower (s)
            ascii-lower-loop s 0 (.len s) |
          :schema $ quote $ Fn String (-> String)
        'ascii-lower-char $ %{} 'CodeEntry
          :doc "|Lowercase a single ASCII character while leaving non-ASCII scalars intact."
          :code $ quote $ defn ascii-lower-char (ch)
            let
                code $ .get-char-code ch
              if
                and (>= code 65) (<= code 90)
                .unwrap-or
                  .get |abcdefghijklmnopqrstuvwxyz $ - code 65
                  , ch
                , ch
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'ascii-lower-loop $ %{} 'CodeEntry (:doc "|Tail-recursive ASCII lowercasing loop.")
          :code $ quote $ defn ascii-lower-loop (s idx total acc)
            if (>= idx total) acc $ let
                ch $ .unwrap-or (.get s idx) |
              recur s (+ idx 1) total $ str acc $ ascii-lower-char ch
          :schema $ quote $ Fn String Number Number String (-> String)
          :tags $ #{} :internal
        'bad-gateway $ %{} 'CodeEntry (:doc "|Construct a 502 bad_gateway ApiError.")
          :code $ quote $ defn bad-gateway (message)
            ApiError :status (assert-type 502 UInt16) :code |bad_gateway :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'bad-request $ %{} 'CodeEntry (:doc "|Construct a 400 bad_request ApiError.")
          :code $ quote $ defn bad-request (message)
            ApiError :status (assert-type 400 UInt16) :code |bad_request :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'check-rate-limit-window $ %{} 'CodeEntry
          :doc "|Evaluate a pure fixed-window rate limit given optional prior RateLimitWindow, current epoch milliseconds, window size in milliseconds, and max-requests quota."
          :code $ quote $ defn check-rate-limit-window (prev-opt now-ms window-ms max-requests)
            let
                win-ms $ if (> window-ms 0) (floor window-ms) 1000
                win-id $ floor $ / now-ms win-ms
                reset-at-ms $ * (+ win-id 1) win-ms
                prev-count $ match prev-opt
                  (:none) (assert-type 0 UInt32)
                  (:some prev)
                    if
                      = (:window-id prev) win-id
                      :count prev
                      assert-type 0 UInt32
              if (< prev-count max-requests)
                let
                    next-count $ to-uint32-clamped $ + (.add prev-count 0) 1
                    rem $ to-uint32-clamped $ - (.add max-requests 0) (.add next-count 0)
                    next-win $ RateLimitWindow :window-id win-id :count next-count
                  RateLimitDecision :allowed true :limit max-requests :remaining rem :reset-at-ms reset-at-ms :retry-after-secs (assert-type 0 UInt32) :next-window next-win
                let
                    raw-retry $ ceil $ / (- reset-at-ms now-ms) 1000
                    retry-secs $ to-uint32-clamped $ if (< raw-retry 1) 1 raw-retry
                    same-win $ RateLimitWindow :window-id win-id :count prev-count
                  RateLimitDecision :allowed false :limit max-requests :remaining (assert-type 0 UInt32) :reset-at-ms reset-at-ms :retry-after-secs retry-secs :next-window same-win
          :schema $ quote $ Fn (Option RateLimitWindow) Number Number UInt32 (-> RateLimitDecision)
          :tests $ [] $ %{} 'TestEntry (:name |fixed-window-allow-exhaust-and-rollover)
            :code $ quote $ let
                cap $ assert-type 2 UInt32
                d1 $ calcit.web.http/check-rate-limit-window None 10000 5000 cap
                d2 $ calcit.web.http/check-rate-limit-window
                  Some $ :next-window d1
                  , 12000 5000 cap
                d3 $ calcit.web.http/check-rate-limit-window
                  Some $ :next-window d2
                  , 12500 5000 cap
                d4 $ calcit.web.http/check-rate-limit-window
                  Some $ :next-window d3
                  , 15000 5000 cap
              assert= true $ :allowed d1
              assert= (assert-type 1 UInt32) (:remaining d1)
              assert= true $ :allowed d2
              assert= (assert-type 0 UInt32) (:remaining d2)
              assert= false $ :allowed d3
              assert= (assert-type 3 UInt32) (:retry-after-secs d3)
              assert= true $ :allowed d4
              assert= (assert-type 1 UInt32) (:remaining d4)
            :tags $ #{} :pure
        'clear-cookie-header $ %{} 'CodeEntry
          :doc "|Build a Set-Cookie HttpHeader that immediately expires the named cookie (Max-Age=0)."
          :code $ quote $ defn clear-cookie-header (name spec)
            set-cookie-header name | $ struct-with spec $ :max-age (Some 0)
          :schema $ quote $ Fn String CookieSpec (-> HttpHeader)
        'created-json $ %{} 'CodeEntry (:doc "|Build a 201 Created JSON HttpResponse.")
          :code $ quote $ defn created-json (payload)
            json-response (assert-type 201 UInt16) payload
          :schema $ quote $ Fn JsonValue (-> HttpResponse)
        'default-session-cookie-spec $ %{} 'CodeEntry
          :doc "|Return hardened default session CookieSpec (Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax)."
          :code $ quote $ defn default-session-cookie-spec ()
            CookieSpec :path |/ :max-age (Some 604800) :http-only true :secure true :same-site $ SameSite :lax
          :schema $ quote $ Fn (-> CookieSpec)
        'error-response $ %{} 'CodeEntry
          :doc "|Render ApiError into a standard JSON error HttpResponse {'ok':false,'error':{'code':...,'message':...,'request_id':...}}."
          :code $ quote $ defn error-response (err)
            let
                req-id-json $ match (:request-id err)
                  (:some rid) (JsonValue :string rid)
                  (:none) (JsonValue :null)
                err-obj $ JsonValue :object $ {}
                  |code $ JsonValue :string $ :code err
                  |message $ JsonValue :string $ :message err
                  |request_id req-id-json
                envelope $ JsonValue :object $ {}
                  |ok $ JsonValue :bool false
                  |error err-obj
                base $ json-response (:status err) envelope
              match (:request-id err)
                (:some rid) (with-header base |X-Request-Id rid)
                (:none) base
          :schema $ quote $ Fn ApiError (-> HttpResponse)
        'etag-matches? $ %{} 'CodeEntry
          :doc "|Check whether request If-None-Match matches the given ETag using RFC 9110 weak comparison."
          :code $ quote $ defn etag-matches? (req etag)
            let
                target $ normalize-etag-token etag
              if (.empty? target) false $ let
                  inm-headers $ headers-named req |if-none-match
                .any? inm-headers $ fn (hdr)
                  let
                      tokens $ .split hdr |,
                    .any? tokens $ fn (raw-tok)
                      let
                          trimmed $ trim-cookie-ws raw-tok
                        if (= trimmed |*) true $ = (normalize-etag-token trimmed) target
          :schema $ quote $ Fn HttpRequest String (-> Bool)
          :tests $ [] $ %{} 'TestEntry (:name |weak-and-wildcard)
            :code $ quote $ let
                req1 $ HttpRequest :method (HttpMethod :get) :path |/x :headers
                  [] $ calcit.web.http/make-header |If-None-Match "|\"v0\", W/\"v1\""
                  , :body $ HttpBody :empty
                req2 $ HttpRequest :method (HttpMethod :get) :path |/x :headers
                  [] $ calcit.web.http/make-header |If-None-Match |*
                  , :body $ HttpBody :empty
              assert= true $ calcit.web.http/etag-matches? req1 |v1
              assert= false $ calcit.web.http/etag-matches? req1 |v2
              assert= true $ calcit.web.http/etag-matches? req2 |v9
            :tags $ #{} :pure
        'find-header-loop $ %{} 'CodeEntry
          :doc "|Internal loop locating first matching header value case-insensitively."
          :code $ quote $ defn find-header-loop (hs idx total target-lower)
            if (>= idx total) None $ match (.get hs idx)
              (:some h)
                if
                  =
                    ascii-lower $ :name h
                    , target-lower
                  Some $ :value h
                  recur hs (+ idx 1) total target-lower
              (:none) None
          :schema $ quote $ Fn (List HttpHeader) Number Number String
            -> $ Option String
          :tags $ #{} :internal
        'forbidden $ %{} 'CodeEntry (:doc "|Construct a 403 forbidden ApiError.")
          :code $ quote $ defn forbidden (message)
            ApiError :status (assert-type 403 UInt16) :code |forbidden :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'form-urlencoded-content-type? $ %{} 'CodeEntry
          :doc "|Check whether request Content-Type essence is application/x-www-form-urlencoded (ASCII case-insensitive, allowing parameters such as ; charset=utf-8)."
          :code $ quote $ defn form-urlencoded-content-type? (req)
            match (header req |content-type)
              (:none) false
              (:some raw-ct)
                let
                    essence $ ascii-lower $ .trim
                      .unwrap-or
                        .first $ .split raw-ct |;
                        , |
                  = essence |application/x-www-form-urlencoded
          :schema $ quote $ Fn HttpRequest (-> Bool)
          :tags $ #{} :internal
        'format-etag-header $ %{} 'CodeEntry
          :doc "|Ensure ETag header value is quoted per RFC 9110."
          :code $ quote $ defn format-etag-header (etag)
            let
                clean $ trim-cookie-ws $ sanitize-header-value etag
              if
                and
                  or (.starts-with? clean "|\"") (.starts-with? clean "|W/\"")
                  .ends-with? clean "|\""
                , clean $ str "|\"" clean "|\""
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'gateway-timeout $ %{} 'CodeEntry (:doc "|Construct a 504 gateway_timeout ApiError.")
          :code $ quote $ defn gateway-timeout (message)
            ApiError :status (assert-type 504 UInt16) :code |gateway_timeout :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'header $ %{} 'CodeEntry
          :doc "|Return the first header value matching name (ASCII case-insensitive) on HttpRequest."
          :code $ quote $ defn header (req name)
            let
                hs $ :headers req
              find-header-loop hs 0 (.len hs) (ascii-lower name)
          :schema $ quote $ Fn HttpRequest String
            -> $ Option String
        'headers-named $ %{} 'CodeEntry
          :doc "|Return all header values matching name (ASCII case-insensitive) on HttpRequest."
          :code $ quote $ defn headers-named (req name)
            let
                target $ ascii-lower name
                init $ []
              foldl (:headers req) init $ fn (acc h)
                fn-type $ Fn (List String) HttpHeader $ -> (List String)
                if
                  =
                    ascii-lower $ :name h
                    , target
                  .append acc $ :value h
                  , acc
          :schema $ quote $ Fn HttpRequest String
            -> $ List String
        'hex-digit-val $ %{} 'CodeEntry (:doc "|Parse an ASCII hex digit character into 0..15.")
          :code $ quote $ defn hex-digit-val (ch)
            let
                code $ .get-char-code ch
              cond
                  and (>= code 48) (<= code 57)
                  Some $ - code 48
                (and (>= code 97) (<= code 102))
                  Some $ - code 87
                (and (>= code 65) (<= code 70))
                  Some $ - code 55
                true None
          :schema $ quote $ Fn String
            -> $ Option Number
          :tags $ #{} :internal
        'html-response $ %{} 'CodeEntry (:doc "|Build a text/html; charset=utf-8 HttpResponse.")
          :code $ quote $ defn html-response (status html)
            HttpResponse :status status :headers
              [] $ make-header |Content-Type "|text/html; charset=utf-8"
              , :body $ HttpBody :text html
          :schema $ quote $ Fn UInt16 String (-> HttpResponse)
        'internal-error $ %{} 'CodeEntry (:doc "|Construct a 500 internal_error ApiError.")
          :code $ quote $ defn internal-error (message)
            ApiError :status (assert-type 500 UInt16) :code |internal_error :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'json-opt-array $ %{} 'CodeEntry
          :doc "|Extract an optional array (List<JsonValue>) field from a JSON object map, returning [] when absent or null, or 400 bad_request ApiError on wrong type."
          :code $ quote $ defn json-opt-array (obj key)
            match (.get obj key)
              (:none)
                Result :ok $ []
              (:some v)
                match v
                  (:null)
                    Result :ok $ []
                  (:array xs) (Result :ok xs)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be an array")
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Result (List JsonValue) ApiError
          :tests $ [] $ %{} 'TestEntry (:name |present-absent-null-and-wrong-type)
            :code $ quote $ let
                items $ [] $ JsonValue :string |x
                obj $ {}
                  |tags $ JsonValue :array items
                  |empty $ JsonValue :null
                  |bad $ JsonValue :number 9
              assert= (Result :ok items) (calcit.web.http/json-opt-array obj |tags)
              assert=
                Result :ok $ []
                calcit.web.http/json-opt-array obj |missing
              assert=
                Result :ok $ []
                calcit.web.http/json-opt-array obj |empty
              match (calcit.web.http/json-opt-array obj |bad)
                (:ok _) (raise "|expected err for number")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-opt-bool $ %{} 'CodeEntry
          :doc "|Extract an optional Bool field from a JSON object map, returning default-val when absent or null, or 400 bad_request ApiError on wrong type."
          :code $ quote $ defn json-opt-bool (obj key default-val)
            match (.get obj key)
              (:none) (Result :ok default-val)
              (:some v)
                match v
                  (:null) (Result :ok default-val)
                  (:bool b) (Result :ok b)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be a boolean")
          :schema $ quote $ Fn (Map String JsonValue) String Bool
            -> $ Result Bool ApiError
          :tests $ [] $ %{} 'TestEntry (:name |present-absent-null-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |active $ JsonValue :bool false
                  |empty $ JsonValue :null
                  |text $ JsonValue :string |true
              assert= (Result :ok false) (calcit.web.http/json-opt-bool obj |active true)
              assert= (Result :ok true) (calcit.web.http/json-opt-bool obj |missing true)
              assert= (Result :ok true) (calcit.web.http/json-opt-bool obj |empty true)
              match (calcit.web.http/json-opt-bool obj |text true)
                (:ok _) (raise "|expected err for string")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-opt-int $ %{} 'CodeEntry
          :doc "|Extract an optional finite safe-integer Number field from a JSON object map, returning default-val when absent or null, or 400 bad_request ApiError on wrong type."
          :code $ quote $ defn json-opt-int (obj key default-val)
            match (.get obj key)
              (:none) (Result :ok default-val)
              (:some v)
                match v
                  (:null) (Result :ok default-val)
                  (:number n)
                    if
                      and
                        = n $ floor n
                        <= n 9007199254740991
                        >= n -9007199254740991
                      Result :ok n
                      Result :err $ bad-request $ str "|field '" key "|' must be an integer"
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be an integer")
          :schema $ quote $ Fn (Map String JsonValue) String Number
            -> $ Result Number ApiError
          :tests $ [] $ %{} 'TestEntry (:name |present-absent-null-float-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |limit $ JsonValue :number 25
                  |empty $ JsonValue :null
                  |bad $ JsonValue :number 1.25
              assert= (Result :ok 25) (calcit.web.http/json-opt-int obj |limit 10)
              assert= (Result :ok 10) (calcit.web.http/json-opt-int obj |missing 10)
              assert= (Result :ok 10) (calcit.web.http/json-opt-int obj |empty 10)
              match (calcit.web.http/json-opt-int obj |bad 10)
                (:ok _) (raise "|expected err for float")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-opt-str $ %{} 'CodeEntry
          :doc "|Extract an optional String field from a JSON object map, returning default-val when absent or null, or 400 bad_request ApiError on wrong type."
          :code $ quote $ defn json-opt-str (obj key default-val)
            match (.get obj key)
              (:none) (Result :ok default-val)
              (:some v)
                match v
                  (:null) (Result :ok default-val)
                  (:string s) (Result :ok s)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be a string")
          :schema $ quote $ Fn (Map String JsonValue) String String
            -> $ Result String ApiError
          :tests $ [] $ %{} 'TestEntry (:name |present-absent-null-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |name $ JsonValue :string |Ada
                  |nick $ JsonValue :null
                  |flag $ JsonValue :bool true
              assert= (Result :ok |Ada) (calcit.web.http/json-opt-str obj |name |anon)
              assert= (Result :ok |anon) (calcit.web.http/json-opt-str obj |missing |anon)
              assert= (Result :ok |anon) (calcit.web.http/json-opt-str obj |nick |anon)
              match (calcit.web.http/json-opt-str obj |flag |anon)
                (:ok _) (raise "|expected err for bool")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-req-array $ %{} 'CodeEntry
          :doc "|Extract a required array (List<JsonValue>) field from a JSON object map, returning 400 bad_request ApiError if missing or not an array."
          :code $ quote $ defn json-req-array (obj key)
            match (.get obj key)
              (:none)
                Result :err $ bad-request $ str "|missing required array field '" key |'
              (:some v)
                match v
                  (:array xs) (Result :ok xs)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be an array")
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Result (List JsonValue) ApiError
          :tests $ [] $ %{} 'TestEntry (:name |array-missing-and-wrong-type)
            :code $ quote $ let
                items $ [] (JsonValue :string |a) (JsonValue :number 2)
                obj $ {}
                  |tags $ JsonValue :array items
                  |single $ JsonValue :string |a
              assert= (Result :ok items) (calcit.web.http/json-req-array obj |tags)
              match (calcit.web.http/json-req-array obj |missing)
                (:ok _) (raise "|expected err for missing")
                (:err err)
                  assert= 400 $ :status err
              match (calcit.web.http/json-req-array obj |single)
                (:ok _) (raise "|expected err for string")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-req-bool $ %{} 'CodeEntry
          :doc "|Extract a required Bool field from a JSON object map, returning 400 bad_request ApiError if missing or not a boolean."
          :code $ quote $ defn json-req-bool (obj key)
            match (.get obj key)
              (:none)
                Result :err $ bad-request $ str "|missing required boolean field '" key |'
              (:some v)
                match v
                  (:bool b) (Result :ok b)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be a boolean")
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Result Bool ApiError
          :tests $ [] $ %{} 'TestEntry (:name |bool-missing-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |active $ JsonValue :bool true
                  |num $ JsonValue :number 1
              assert= (Result :ok true) (calcit.web.http/json-req-bool obj |active)
              match (calcit.web.http/json-req-bool obj |missing)
                (:ok _) (raise "|expected err for missing")
                (:err err)
                  assert= 400 $ :status err
              match (calcit.web.http/json-req-bool obj |num)
                (:ok _) (raise "|expected err for number")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-req-int $ %{} 'CodeEntry
          :doc "|Extract a required finite safe-integer Number field from a JSON object map, returning 400 bad_request ApiError if missing or not an integer."
          :code $ quote $ defn json-req-int (obj key)
            match (.get obj key)
              (:none)
                Result :err $ bad-request $ str "|missing required integer field '" key |'
              (:some v)
                match v
                  (:number n)
                    if
                      and
                        = n $ floor n
                        <= n 9007199254740991
                        >= n -9007199254740991
                      Result :ok n
                      Result :err $ bad-request $ str "|field '" key "|' must be an integer"
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be an integer")
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Result Number ApiError
          :tests $ [] $ %{} 'TestEntry (:name |integer-float-missing-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |count $ JsonValue :number 42
                  |neg $ JsonValue :number -7
                  |ratio $ JsonValue :number 3.5
                  |label $ JsonValue :string |42
              assert= (Result :ok 42) (calcit.web.http/json-req-int obj |count)
              assert= (Result :ok -7) (calcit.web.http/json-req-int obj |neg)
              match (calcit.web.http/json-req-int obj |ratio)
                (:ok _) (raise "|expected err for float")
                (:err err)
                  assert= 400 $ :status err
              match (calcit.web.http/json-req-int obj |label)
                (:ok _) (raise "|expected err for string")
                (:err err)
                  assert= 400 $ :status err
              match (calcit.web.http/json-req-int obj |missing)
                (:ok _) (raise "|expected err for missing")
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'json-req-str $ %{} 'CodeEntry
          :doc "|Extract a required String field from a JSON object map, returning 400 bad_request ApiError if missing or not a string."
          :code $ quote $ defn json-req-str (obj key)
            match (.get obj key)
              (:none)
                Result :err $ bad-request $ str "|missing required string field '" key |'
              (:some v)
                match v
                  (:string s) (Result :ok s)
                  _ $ Result :err $ bad-request (str "|field '" key "|' must be a string")
          :schema $ quote $ Fn (Map String JsonValue) String
            -> $ Result String ApiError
          :tests $ [] $ %{} 'TestEntry (:name |string-missing-and-wrong-type)
            :code $ quote $ let
                obj $ {}
                  |name $ JsonValue :string |Ada
                  |age $ JsonValue :number 36
              assert= (Result :ok |Ada) (calcit.web.http/json-req-str obj |name)
              match (calcit.web.http/json-req-str obj |missing)
                (:ok _) (raise "|expected err for missing")
                (:err err)
                  do
                    assert= 400 $ :status err
                    assert= true $ .includes? (:message err) |missing
              match (calcit.web.http/json-req-str obj |age)
                (:ok _) (raise "|expected err for number")
                (:err err)
                  do
                    assert= 400 $ :status err
                    assert= true $ .includes? (:message err) |age
            :tags $ #{} :pure
        'json-response $ %{} 'CodeEntry
          :doc "|Build a UTF-8 JSON HttpResponse with the given UInt16 status code."
          :code $ quote $ defn json-response (status payload)
            HttpResponse :status status :headers
              [] $ make-header |Content-Type "|application/json; charset=utf-8"
              , :body $ HttpBody :text $ .to-json payload
          :schema $ quote $ Fn UInt16 JsonValue (-> HttpResponse)
        'make-header $ %{} 'CodeEntry
          :doc "|Construct an HttpHeader with CR/LF stripped from name and value."
          :code $ quote $ defn make-header (name value)
            HttpHeader :name (sanitize-header-value name) :value $ sanitize-header-value value
          :schema $ quote $ Fn String String (-> HttpHeader)
        'map-err->api-error $ %{} 'CodeEntry
          :doc "|Map a Result<T, E> error payload into ApiError via to-err so downstream calls compose cleanly inside let?."
          :code $ quote $ defn map-err->api-error (res to-err)
            match res
              (:ok v) (Result :ok v)
              (:err e)
                Result :err $ to-err e
          :schema $ quote $ Fn (Result T E)
            Fn E $ -> ApiError
            -> $ Result T ApiError
            :generics T E
          :tests $ [] $ %{} 'TestEntry (:name |ok-and-mapped-err)
            :code $ quote $ do
              let
                  ok-res $ assert-type (Result :ok 7) (Result Number String)
                  err-res $ assert-type (Result :err "|db timeout") (Result Number String)
                assert= (Result :ok 7) (calcit.web.http/map-err->api-error ok-res calcit.web.http/internal-error)
                match (calcit.web.http/map-err->api-error err-res calcit.web.http/internal-error)
                  (:ok _) (raise "|expected err")
                  (:err err)
                    do
                      assert= 500 $ :status err
                      assert= "|db timeout" $ :message err
            :tags $ #{} :pure
        'method-not-allowed $ %{} 'CodeEntry (:doc "|Construct a 405 method_not_allowed ApiError.")
          :code $ quote $ defn method-not-allowed (message)
            ApiError :status (assert-type 405 UInt16) :code |method_not_allowed :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'mime-type-for-path $ %{} 'CodeEntry
          :doc "|Return deterministic Content-Type header value for standard Web asset extensions, falling back to application/octet-stream."
          :code $ quote $ defn mime-type-for-path (raw-path)
            let
                clean-path $ .unwrap-or
                  .get (split-raw-path raw-path) 0
                  , |
                base $ path-basename clean-path
              match (.rsplit-once base |.)
                (:none) |application/octet-stream
                (:some pair)
                  let
                      ext $ ascii-lower $ .unwrap-or (.get pair 1) |
                    cond
                        = ext |html
                        , "|text/html; charset=utf-8"
                      (or (= ext |mjs) (= ext |js))
                        , "|text/javascript; charset=utf-8"
                      (= ext |css) "|text/css; charset=utf-8"
                      (= ext |json) "|application/json; charset=utf-8"
                      (= ext |svg) |image/svg+xml
                      (= ext |wasm) |application/wasm
                      (= ext |png) |image/png
                      (or (= ext |jpg) (= ext |jpeg))
                        , |image/jpeg
                      (= ext |webp) |image/webp
                      (= ext |ico) |image/x-icon
                      (= ext |txt) "|text/plain; charset=utf-8"
                      (= ext |pdf) |application/pdf
                      true |application/octet-stream
          :schema $ quote $ Fn String (-> String)
          :tests $ [] $ %{} 'TestEntry (:name |standard-web-extensions-and-fallback)
            :code $ quote $ do
              assert= "|text/html; charset=utf-8" $ calcit.web.http/mime-type-for-path |/index.html
              assert= "|text/javascript; charset=utf-8" $ calcit.web.http/mime-type-for-path |/assets/app.MJS?v=1
              assert= "|text/javascript; charset=utf-8" $ calcit.web.http/mime-type-for-path |bundle.js
              assert= "|text/css; charset=utf-8" $ calcit.web.http/mime-type-for-path |/styles/main.css
              assert= "|application/json; charset=utf-8" $ calcit.web.http/mime-type-for-path |manifest.json
              assert= |image/svg+xml $ calcit.web.http/mime-type-for-path |icon.svg
              assert= |application/wasm $ calcit.web.http/mime-type-for-path |/pkg/module.wasm
              assert= |image/png $ calcit.web.http/mime-type-for-path |avatar.PNG
              assert= |image/jpeg $ calcit.web.http/mime-type-for-path |photo.jpg
              assert= |image/jpeg $ calcit.web.http/mime-type-for-path |photo.JPEG
              assert= |image/webp $ calcit.web.http/mime-type-for-path |banner.webp
              assert= |image/x-icon $ calcit.web.http/mime-type-for-path |/favicon.ico
              assert= "|text/plain; charset=utf-8" $ calcit.web.http/mime-type-for-path |notes.txt
              assert= |application/pdf $ calcit.web.http/mime-type-for-path |manual.pdf
              assert= |application/octet-stream $ calcit.web.http/mime-type-for-path |/releases/v1.0/binary
              assert= |application/octet-stream $ calcit.web.http/mime-type-for-path |archive.bin
            :tags $ #{} :pure
        'no-content-response $ %{} 'CodeEntry (:doc "|Build an empty 204 No Content HttpResponse.")
          :code $ quote $ defn no-content-response ()
            HttpResponse :status (assert-type 204 UInt16) :headers ([]) :body $ HttpBody :empty
          :schema $ quote $ Fn (-> HttpResponse)
        'normalize-etag-token $ %{} 'CodeEntry
          :doc "|Normalize an entity-tag for RFC 9110 weak ETag comparison."
          :code $ quote $ defn normalize-etag-token (raw)
            let
                t $ trim-cookie-ws raw
                without-weak $ cond
                    .starts-with? t |W/
                    .strip-prefix t |W/
                  (.starts-with? t |w/) (.strip-prefix t |w/)
                  true t
                n $ .len without-weak
              if
                and (>= n 2) (.starts-with? without-weak "|\"") (.ends-with? without-weak "|\"")
                .slice without-weak 1 $ Some $ - n 1
                , without-weak
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'not-found $ %{} 'CodeEntry (:doc "|Construct a 404 not_found ApiError.")
          :code $ quote $ defn not-found (message)
            ApiError :status (assert-type 404 UInt16) :code |not_found :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'not-modified-response $ %{} 'CodeEntry
          :doc "|Build a 304 Not Modified HttpResponse with ETag header and empty body."
          :code $ quote $ defn not-modified-response (etag)
            HttpResponse :status (assert-type 304 UInt16) :headers
              [] $ make-header |ETag $ format-etag-header etag
              , :body $ HttpBody :empty
          :schema $ quote $ Fn String (-> HttpResponse)
        'ok-json $ %{} 'CodeEntry (:doc "|Build a 200 OK JSON HttpResponse.")
          :code $ quote $ defn ok-json (payload)
            json-response (assert-type 200 UInt16) payload
          :schema $ quote $ Fn JsonValue (-> HttpResponse)
        'option-or-err $ %{} 'CodeEntry
          :doc "|Convert Option<T> into Result<T, ApiError>, returning err when None."
          :code $ quote $ defn option-or-err (opt err)
            match opt
              (:some v) (Result :ok v)
              (:none) (Result :err err)
          :schema $ quote $ Fn (Option T) ApiError
            -> $ Result T ApiError
            :generics T
          :tests $ [] $ %{} 'TestEntry (:name |some-and-none)
            :code $ quote $ do
              assert= (Result :ok |abc)
                calcit.web.http/option-or-err (Some |abc) (calcit.web.http/bad-request |missing)
              let
                  none-str $ assert-type None $ Option String
                match
                  calcit.web.http/option-or-err none-str $ calcit.web.http/forbidden |denied
                  (:ok _) (raise "|expected err")
                  (:err err)
                    do
                      assert= 403 $ :status err
                      assert= |denied $ :message err
            :tags $ #{} :pure
        'or-bad-request $ %{} 'CodeEntry
          :doc "|Convert Result<T, String> into Result<T, ApiError> using 400 bad_request on error."
          :code $ quote $ defn or-bad-request (res)
            match res
              (:ok v) (Result :ok v)
              (:err msg)
                Result :err $ bad-request msg
          :schema $ quote $ Fn (Result T String)
            -> $ Result T ApiError
            :generics T
          :tests $ [] $ %{} 'TestEntry (:name |ok-and-400)
            :code $ quote $ do
              let
                  ok-res $ assert-type (Result :ok |yes) (Result String String)
                  err-res $ assert-type (Result :err "|bad input") (Result String String)
                assert= (Result :ok |yes) (calcit.web.http/or-bad-request ok-res)
                match (calcit.web.http/or-bad-request err-res)
                  (:ok _) (raise "|expected err")
                  (:err err)
                    do
                      assert= 400 $ :status err
                      assert= "|bad input" $ :message err
            :tags $ #{} :pure
        'or-internal-error $ %{} 'CodeEntry
          :doc "|Convert Result<T, String> into Result<T, ApiError> using 500 internal_error on error."
          :code $ quote $ defn or-internal-error (res)
            match res
              (:ok v) (Result :ok v)
              (:err msg)
                Result :err $ internal-error msg
          :schema $ quote $ Fn (Result T String)
            -> $ Result T ApiError
            :generics T
          :tests $ [] $ %{} 'TestEntry (:name |ok-and-500)
            :code $ quote $ do
              let
                  ok-res $ assert-type (Result :ok 1) (Result Number String)
                  err-res $ assert-type (Result :err |boom) (Result Number String)
                assert= (Result :ok 1) (calcit.web.http/or-internal-error ok-res)
                match (calcit.web.http/or-internal-error err-res)
                  (:ok _) (raise "|expected err")
                  (:err err)
                    do
                      assert= 500 $ :status err
                      assert= |boom $ :message err
            :tags $ #{} :pure
        'or-not-found $ %{} 'CodeEntry
          :doc "|Convert Option<T> into Result<T, ApiError> using 404 not_found with msg when None."
          :code $ quote $ defn or-not-found (opt msg)
            match opt
              (:some v) (Result :ok v)
              (:none)
                Result :err $ not-found msg
          :schema $ quote $ Fn (Option T) String
            -> $ Result T ApiError
            :generics T
          :tests $ [] $ %{} 'TestEntry (:name |some-and-404)
            :code $ quote $ do
              assert= (Result :ok |item-1)
                calcit.web.http/or-not-found (Some |item-1) |missing
              let
                  none-str $ assert-type None $ Option String
                match (calcit.web.http/or-not-found none-str "|item not found")
                  (:ok _) (raise "|expected err")
                  (:err err)
                    do
                      assert= 404 $ :status err
                      assert= "|item not found" $ :message err
            :tags $ #{} :pure
        'parse-cookies $ %{} 'CodeEntry
          :doc "|Parse RFC 6265 Cookie request headers into Map<String, String> (first cookie match wins per RFC 6265 §5.4)."
          :code $ quote $ defn parse-cookies (req)
            let
                cookie-headers $ headers-named req |cookie
                init-map $ {}
              foldl cookie-headers init-map $ fn (acc hdr)
                fn-type $ Fn (Map String String) String $ -> (Map String String)
                let
                    parts $ .split hdr |;
                  foldl parts acc $ fn (inner raw-part)
                    let
                        part $ trim-cookie-ws raw-part
                      match (.split-once part |=)
                        (:none) inner
                        (:some pair)
                          let
                              k $ trim-cookie-ws $ .unwrap-or (.get pair 0) |
                              raw-v $ trim-cookie-ws $ .unwrap-or (.get pair 1) |
                              v $ if
                                and
                                  >= (.len raw-v) 2
                                  .starts-with? raw-v "|\""
                                  .ends-with? raw-v "|\""
                                .slice raw-v 1 $ Some $ - (.len raw-v) 1
                                , raw-v
                            if
                              or (.empty? k) (.contains-key? inner k)
                              , inner $ assoc inner k v
          :schema $ quote $ Fn HttpRequest
            -> $ Map String String
        'parse-digits-loop $ %{} 'CodeEntry
          :doc "|Parse unsigned base-10 digits within IEEE-754 exact safe integer range."
          :code $ quote $ defn parse-digits-loop (s idx total acc)
            if (>= idx total) (Some acc)
              let
                  ch $ .unwrap-or (.get s idx) |
                  code $ .get-char-code ch
                if
                  and (>= code 48) (<= code 57)
                  let
                      digit $ - code 48
                      next-acc $ + (* acc 10) digit
                    if (<= next-acc 9007199254740991)
                      recur s (+ idx 1) total next-acc
                      , None
                  , None
          :schema $ quote $ Fn String Number Number Number
            -> $ Option Number
          :tags $ #{} :internal
        'parse-page-params $ %{} 'CodeEntry
          :doc "|Parse and validate 1-based 'page' and 'limit' query parameters (clamping limit to max-limit and computing 0-based offset)."
          :code $ quote $ defn parse-page-params (query default-limit max-limit)
            if
              or (< default-limit 1) (< max-limit 1) (> default-limit max-limit)
              Result :err "|invalid pagination bounds: expected 1 <= default-limit <= max-limit"
              match (query-int query |page)
                (:err e) (Result :err e)
                (:ok opt-page)
                  let
                      page $ .unwrap-or opt-page 1
                    if (< page 1) (Result :err "|query parameter 'page' must be >= 1")
                      match (query-int query |limit)
                        (:err e) (Result :err e)
                        (:ok opt-limit)
                          let
                              raw-limit $ .unwrap-or opt-limit default-limit
                            if (< raw-limit 1) (Result :err "|query parameter 'limit' must be >= 1")
                              let
                                  limit $ if (> raw-limit max-limit) max-limit raw-limit
                                  offset $ * (- page 1) limit
                                Result :ok $ PageParams :page page :limit limit :offset offset
          :schema $ quote $ Fn
            Map String $ List String
            , Number Number
              -> $ Result PageParams String
          :tests $ [] $ %{} 'TestEntry (:name |pagination-bounds)
            :code $ quote $ match (calcit.web.http/parse-query |page=3&limit=250)
              (:err e) (raise e)
              (:ok q)
                do $ assert=
                  Result :ok $ calcit.web.http/PageParams :page 3 :limit 100 :offset 200
                  calcit.web.http/parse-page-params q 20 100
            :tags $ #{} :pure
        'parse-query $ %{} 'CodeEntry
          :doc "|Parse URL query string into Map<String, List<String>>, preserving repeated keys in order."
          :code $ quote $ defn parse-query (raw-query)
            let
                cleaned $ if (.starts-with? raw-query |?) (.strip-prefix raw-query |?) raw-query
              if (.empty? cleaned)
                Result :ok $ {}
                let
                    segs $ .split cleaned |&
                  parse-query-segments-loop segs 0 (.len segs) ({})
          :schema $ quote $ Fn String
            -> $ Result
              Map String $ List String
              , String
        'parse-query-segments-loop $ %{} 'CodeEntry
          :doc "|Internal loop parsing '&'-delimited query segments."
          :code $ quote $ defn parse-query-segments-loop (segs idx total acc)
            if (>= idx total) (Result :ok acc)
              let
                  seg $ .unwrap-or (.get segs idx) |
                if (.empty? seg)
                  recur segs (+ idx 1) total acc
                  let
                      raw-pair $ match (.split-once seg |=)
                        (:some p) p
                        (:none) ([] seg |)
                      raw-k $ .unwrap-or (.get raw-pair 0) |
                      raw-v $ .unwrap-or (.get raw-pair 1) |
                    match (percent-decode-utf8 raw-k)
                      (:err e) (Result :err e)
                      (:ok k)
                        match (percent-decode-utf8 raw-v)
                          (:err e) (Result :err e)
                          (:ok v)
                            let
                                prev $ .unwrap-or (.get acc k) ([])
                                next-acc $ assoc acc k $ .append prev v
                              recur segs (+ idx 1) total next-acc
          :schema $ quote $ Fn (List String) Number Number
            Map String $ List String
            -> $ Result
              Map String $ List String
              , String
          :tags $ #{} :internal
        'parse-strict-int $ %{} 'CodeEntry
          :doc "|Parse a base-10 signed integer strictly without trailing garbage or floats."
          :code $ quote $ defn parse-strict-int (raw)
            let
                s $ .trim raw "| "
                n $ .len s
              if (= n 0) (Result :err "|expected integer, got empty string")
                let
                    first-ch $ .unwrap-or (.get s 0) |
                    neg? $ = first-ch |-
                    pos? $ = first-ch |+
                    start $ if (or neg? pos?) 1 0
                  if (>= start n)
                    Result :err $ str "|invalid integer: " raw
                    match (parse-digits-loop s start n 0)
                      (:some mag)
                        Result :ok $ if neg?
                          if (= mag 0) 0 $ - 0 mag
                          , mag
                      (:none)
                        Result :err $ str "|invalid integer: " raw
          :schema $ quote $ Fn String
            -> $ Result Number String
          :tags $ #{} :internal
        'path-basename $ %{} 'CodeEntry
          :doc "|Extract filename component after the last '/' or '\\'."
          :code $ quote $ defn path-basename (clean-path)
            let
                normalized $ .replace clean-path |\ |/
              match (.rsplit-once normalized |/)
                (:some pair)
                  .unwrap-or (.get pair 1) |
                (:none) normalized
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'payload-too-large $ %{} 'CodeEntry (:doc "|Construct a 413 payload_too_large ApiError.")
          :code $ quote $ defn payload-too-large (message)
            ApiError :status (assert-type 413 UInt16) :code |payload_too_large :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'percent-decode-loop $ %{} 'CodeEntry
          :doc "|Internal loop decoding application/x-www-form-urlencoded + and %XX UTF-8 sequences."
          :code $ quote $ defn percent-decode-loop (s idx total acc)
            if (>= idx total) (utf8-bytes->string acc)
              let
                  ch $ .unwrap-or (.get s idx) |
                cond
                    = ch |+
                    recur s (+ idx 1) total $ .append acc 32
                  (= ch |%)
                    if
                      >= (+ idx 2) total
                      Result :err "|percent-decode-utf8: truncated %XX escape"
                      let
                          c1 $ .unwrap-or
                            .get s $ + idx 1
                            , |
                          c2 $ .unwrap-or
                            .get s $ + idx 2
                            , |
                        match (hex-digit-val c1)
                          (:some hi)
                            match (hex-digit-val c2)
                              (:some lo)
                                recur s (+ idx 3) total $ .append acc $ + (* hi 16) lo
                              (:none) (Result :err "|percent-decode-utf8: invalid hex digit")
                          (:none) (Result :err "|percent-decode-utf8: invalid hex digit")
                  true $ recur s (+ idx 1) total $ append-scalar-utf8-bytes acc (.get-char-code ch)
          :schema $ quote $ Fn String Number Number (List Number)
            -> $ Result String String
          :tags $ #{} :internal
        'percent-decode-utf8 $ %{} 'CodeEntry
          :doc "|Decode query/form percent-encoded UTF-8 string (translating '+' to space and validating multi-byte %XX UTF-8)."
          :code $ quote $ defn percent-decode-utf8 (s)
            percent-decode-loop s 0 (.len s) ([])
          :schema $ quote $ Fn String
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |utf8-and-plus)
            :code $ quote $ do
              assert= (Result :ok "|你好 world!") (calcit.web.http/percent-decode-utf8 |%E4%BD%A0%E5%A5%BD+world%21)
              assert= true $ .err? $ calcit.web.http/percent-decode-utf8 |%FF%FE
              assert= true $ .err? $ calcit.web.http/percent-decode-utf8 |%2
            :tags $ #{} :pure
        'query-first $ %{} 'CodeEntry
          :doc "|Return the first value for key in parsed query parameters, if present."
          :code $ quote $ defn query-first (query key)
            .and-then (.get query key)
              fn (vals)
                fn-type $ Fn (List String)
                  -> $ Option String
                .first vals
          :schema $ quote $ Fn
            Map String $ List String
            , String
              -> $ Option String
        'query-int $ %{} 'CodeEntry
          :doc "|Read an optional strict integer query parameter."
          :code $ quote $ defn query-int (query key)
            match (query-first query key)
              (:none) (Result :ok None)
              (:some raw)
                match (parse-strict-int raw)
                  (:ok n)
                    Result :ok $ Some n
                  (:err msg)
                    Result :err $ str "|query parameter '" key "|': " msg
          :schema $ quote $ Fn
            Map String $ List String
            , String
              -> $ Result (Option Number) String
        'rate-limit-headers $ %{} 'CodeEntry
          :doc "|Format X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, and (when rejected) Retry-After headers from a RateLimitDecision."
          :code $ quote $ defn rate-limit-headers (decision)
            let
                reset-secs $ floor $ / (:reset-at-ms decision) 1000
                base $ []
                  make-header |X-RateLimit-Limit $ .to-string $ :limit decision
                  make-header |X-RateLimit-Remaining $ .to-string $ :remaining decision
                  make-header |X-RateLimit-Reset $ .to-string reset-secs
              if (:allowed decision) base $ .append base $ make-header |Retry-After
                .to-string $ :retry-after-secs decision
          :schema $ quote $ Fn RateLimitDecision
            -> $ List HttpHeader
          :tests $ [] $ %{} 'TestEntry (:name |rate-limit-and-retry-after-headers)
            :code $ quote $ let
                cap $ assert-type 1 UInt32
                d-ok $ calcit.web.http/check-rate-limit-window None 60000 10000 cap
                d-deny $ calcit.web.http/check-rate-limit-window
                  Some $ :next-window d-ok
                  , 62000 10000 cap
                req-ok $ HttpRequest :method (HttpMethod :get) :path |/ :headers (calcit.web.http/rate-limit-headers d-ok) :body $ HttpBody :empty
                req-deny $ HttpRequest :method (HttpMethod :get) :path |/ :headers (calcit.web.http/rate-limit-headers d-deny) :body $ HttpBody :empty
              assert= (Some |1) (calcit.web.http/header req-ok |x-ratelimit-limit)
              assert= (Some |0) (calcit.web.http/header req-ok |x-ratelimit-remaining)
              assert= (Some |70) (calcit.web.http/header req-ok |x-ratelimit-reset)
              assert= None $ calcit.web.http/header req-ok |retry-after
              assert= (Some |8) (calcit.web.http/header req-deny |retry-after)
            :tags $ #{} :pure
        'read-body-text $ %{} 'CodeEntry
          :doc "|Decode HttpRequest body as UTF-8 text after enforcing max-bytes (413 on overflow, 400 on invalid UTF-8)."
          :code $ quote $ defn read-body-text (req max-bytes)
            if (< max-bytes 0)
              Result :err $ payload-too-large "|request body exceeds max-bytes limit"
              match (:body req)
                (:empty) (Result :ok |)
                (:text s)
                  if
                    > (.utf8-byte-count s) max-bytes
                    Result :err $ payload-too-large $ str "|request body exceeds " max-bytes "| bytes"
                    Result :ok s
                (:bytes buf)
                  if
                    > (.len buf) max-bytes
                    Result :err $ payload-too-large $ str "|request body exceeds " max-bytes "| bytes"
                    match (.to-utf8 buf)
                      (:ok s) (Result :ok s)
                      (:err msg)
                        Result :err $ bad-request $ str "|invalid UTF-8 request body: " msg
          :schema $ quote $ Fn HttpRequest Number
            -> $ Result String ApiError
        'read-form-body $ %{} 'CodeEntry
          :doc "|Read and parse application/x-www-form-urlencoded HttpRequest body after validating Content-Type (415) and enforcing max-bytes (413 on overflow, 400 on malformed UTF-8 or percent-encoding)."
          :code $ quote $ defn read-form-body (req max-bytes)
            if
              not $ form-urlencoded-content-type? req
              Result :err $ unsupported-media-type "|Content-Type must be application/x-www-form-urlencoded"
              match (read-body-text req max-bytes)
                (:err api-err) (Result :err api-err)
                (:ok text)
                  match (parse-query text)
                    (:ok fields) (Result :ok fields)
                    (:err msg)
                      Result :err $ bad-request $ str "|invalid form-urlencoded body: " msg
          :schema $ quote $ Fn HttpRequest Number
            -> $ Result
              Map String $ List String
              , ApiError
          :tests $ [] $ %{} 'TestEntry (:name |urlencoded-utf8-content-type-and-limits)
            :code $ quote $ let
                valid-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers
                  [] $ calcit.web.http/make-header |Content-Type "|Application/X-WWW-Form-Urlencoded; charset=utf-8"
                  , :body $ HttpBody :text |name=%E4%BD%A0%E5%A5%BD+WASI&tag=a&tag=b
                empty-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers
                  [] $ calcit.web.http/make-header |content-type |application/x-www-form-urlencoded
                  , :body $ HttpBody :empty
                missing-ct-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers ([]) :body $ HttpBody :text |a=1
                wrong-ct-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers
                  [] $ calcit.web.http/make-header |Content-Type |application/json
                  , :body $ HttpBody :text "|{\"a\":1}"
                bad-suffix-ct-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers
                  [] $ calcit.web.http/make-header |Content-Type |application/x-www-form-urlencoded-extra
                  , :body $ HttpBody :text |a=1
                bad-pct-req $ HttpRequest :method (HttpMethod :post) :path |/form :headers
                  [] $ calcit.web.http/make-header |Content-Type |application/x-www-form-urlencoded
                  , :body $ HttpBody :text |a=%ZZ
              match (calcit.web.http/read-form-body valid-req 128)
                (:err _) (raise "|expected valid UTF-8 form body to parse")
                (:ok fields)
                  do
                    assert= (Some "|你好 WASI") (calcit.web.http/query-first fields |name)
                    assert=
                      Some $ [] |a |b
                      .get fields |tag
              assert=
                Result :ok $ {}
                calcit.web.http/read-form-body empty-req 128
              match (calcit.web.http/read-form-body valid-req 12)
                (:ok _) (raise "|expected payload > max-bytes to return 413")
                (:err err)
                  assert= 413 $ :status err
              match (calcit.web.http/read-form-body missing-ct-req 128)
                (:ok _) (raise "|expected missing Content-Type to return 415")
                (:err err)
                  assert= 415 $ :status err
              match (calcit.web.http/read-form-body wrong-ct-req 128)
                (:ok _) (raise "|expected wrong Content-Type to return 415")
                (:err err)
                  assert= 415 $ :status err
              match (calcit.web.http/read-form-body bad-suffix-ct-req 128)
                (:ok _)
                  raise "|expected invalid Content-Type suffix to return 415"
                (:err err)
                  assert= 415 $ :status err
              match (calcit.web.http/read-form-body bad-pct-req 128)
                (:ok _)
                  raise "|expected malformed percent-encoding to return 400"
                (:err err)
                  assert= 400 $ :status err
            :tags $ #{} :pure
        'read-json-body $ %{} 'CodeEntry
          :doc "|Read and parse JSON HttpRequest body after enforcing max-bytes (413 on overflow, 400 on empty/malformed JSON)."
          :code $ quote $ defn read-json-body (req max-bytes)
            match (read-body-text req max-bytes)
              (:err api-err) (Result :err api-err)
              (:ok text)
                if (.blank? text)
                  Result :err $ bad-request "|request JSON body cannot be empty"
                  match (json:parse text)
                    (:ok doc) (Result :ok doc)
                    (:err msg)
                      Result :err $ bad-request $ str "|invalid JSON body: " msg
          :schema $ quote $ Fn HttpRequest Number
            -> $ Result JsonValue ApiError
        'require-json-object $ %{} 'CodeEntry
          :doc "|Require JsonValue to be a :object variant, returning Map<String, JsonValue> or a 400 bad_request ApiError."
          :code $ quote $ defn require-json-object (doc)
            match doc
              (:object obj) (Result :ok obj)
              _ $ Result :err $ bad-request "|expected JSON object"
          :schema $ quote $ Fn JsonValue
            -> $ Result (Map String JsonValue) ApiError
          :tests $ [] $ %{} 'TestEntry (:name |object-and-non-object)
            :code $ quote $ do
              let
                  obj $ {} $ |k (JsonValue :string |v)
                assert= (Result :ok obj)
                  calcit.web.http/require-json-object $ JsonValue :object obj
              match
                calcit.web.http/require-json-object $ JsonValue :array $ []
                (:ok _) (raise "|expected err for array")
                (:err err)
                  do
                    assert= 400 $ :status err
                    assert= |bad_request $ :code err
            :tags $ #{} :pure
        'respond-with-etag $ %{} 'CodeEntry
          :doc "|Build a conditional ETag response: returns 304 Not Modified with ETag + extra-headers and empty body when If-None-Match matches etag-token, or 200 OK with Content-Type, ETag, extra-headers, and body otherwise."
          :code $ quote $ defn respond-with-etag (req etag-token content-type body extra-headers)
            if (etag-matches? req etag-token)
              with-headers (not-modified-response etag-token) extra-headers
              let
                  hdrs $ [] (make-header |Content-Type content-type)
                    make-header |ETag $ format-etag-header etag-token
                  base $ HttpResponse :status (assert-type 200 UInt16) :headers hdrs :body body
                with-headers base extra-headers
          :schema $ quote $ Fn HttpRequest String String HttpBody (List HttpHeader) (-> HttpResponse)
          :tests $ [] $ %{} 'TestEntry (:name |conditional-200-vs-304-and-extra-headers)
            :code $ quote $ let
                miss-req $ HttpRequest :method (HttpMethod :get) :path |/asset.js :headers ([]) :body $ HttpBody :empty
                hit-req $ HttpRequest :method (HttpMethod :get) :path |/asset.js :headers
                  [] $ calcit.web.http/make-header |If-None-Match "|\"sha-256-abc\""
                  , :body $ HttpBody :empty
                weak-hit-req $ HttpRequest :method (HttpMethod :get) :path |/asset.js :headers
                  [] $ calcit.web.http/make-header |If-None-Match "|W/\"sha-256-abc\""
                  , :body $ HttpBody :empty
                extra $ [] $ calcit.web.http/make-header |Cache-Control "|public, max-age=3600"
                r200 $ calcit.web.http/respond-with-etag miss-req |sha-256-abc "|text/javascript; charset=utf-8" (HttpBody :text "|export default 1;") extra
                r304 $ calcit.web.http/respond-with-etag hit-req |sha-256-abc "|text/javascript; charset=utf-8" (HttpBody :text "|export default 1;") extra
                r304-weak $ calcit.web.http/respond-with-etag weak-hit-req |sha-256-abc "|text/javascript; charset=utf-8" (HttpBody :text "|export default 1;") extra
                r200-probe $ HttpRequest :method (HttpMethod :get) :path |/ :headers (:headers r200) :body $ HttpBody :empty
                r304-probe $ HttpRequest :method (HttpMethod :get) :path |/ :headers (:headers r304) :body $ HttpBody :empty
              assert= 200 $ :status r200
              assert= (HttpBody :text "|export default 1;") (:body r200)
              assert= (Some "|\"sha-256-abc\"") (calcit.web.http/header r200-probe |etag)
              assert= (Some "|text/javascript; charset=utf-8") (calcit.web.http/header r200-probe |content-type)
              assert= (Some "|public, max-age=3600") (calcit.web.http/header r200-probe |cache-control)
              assert= 304 $ :status r304
              assert= (HttpBody :empty) (:body r304)
              assert= (Some "|\"sha-256-abc\"") (calcit.web.http/header r304-probe |etag)
              assert= (Some "|public, max-age=3600") (calcit.web.http/header r304-probe |cache-control)
              assert= None $ calcit.web.http/header r304-probe |content-type
              assert= 304 $ :status r304-weak
            :tags $ #{} :pure
        'same-site-label $ %{} 'CodeEntry (:doc "|Format SameSite enum variant for Set-Cookie.")
          :code $ quote $ defn same-site-label (ss)
            match ss
              (:lax) |Lax
              (:strict) |Strict
              (:none) |None
          :schema $ quote $ Fn SameSite (-> String)
          :tags $ #{} :internal
        'sanitize-cookie-part $ %{} 'CodeEntry (:doc "|Strip CR, LF, and ';' from cookie components.")
          :code $ quote $ defn sanitize-cookie-part (s)
            .replace (sanitize-header-value s) |; |
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'sanitize-header-value $ %{} 'CodeEntry
          :doc "|Strip CR and LF from header names and values to prevent HTTP response splitting."
          :code $ quote $ defn sanitize-header-value (s)
            .replace (.replace s "|" |) "|\n" |
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'set-cookie-header $ %{} 'CodeEntry
          :doc "|Build a Set-Cookie HttpHeader from cookie name, value, and CookieSpec."
          :code $ quote $ defn set-cookie-header (name value spec)
            let
                clean-name $ sanitize-cookie-part name
                clean-val $ sanitize-cookie-part value
                raw-path $ sanitize-cookie-part $ :path spec
                clean-path $ if (.empty? raw-path) |/ raw-path
                base $ str clean-name |= clean-val "|; Path=" clean-path
                with-age $ match (:max-age spec)
                  (:some secs)
                    let
                        clamped $ if (< secs 0) 0 $ floor secs
                      str base "|; Max-Age=" clamped
                  (:none) base
                with-ho $ if (:http-only spec) (str with-age "|; HttpOnly") with-age
                with-sec $ if (:secure spec) (str with-ho "|; Secure") with-ho
                full $ str with-sec "|; SameSite=" $ same-site-label (:same-site spec)
              make-header |Set-Cookie full
          :schema $ quote $ Fn String String CookieSpec (-> HttpHeader)
          :tests $ [] $ %{} 'TestEntry (:name |cookie-formatting)
            :code $ quote $ let
                spec $ calcit.web.http/default-session-cookie-spec
                hdr $ calcit.web.http/set-cookie-header |cw_sid |tok123 spec
                clr $ calcit.web.http/clear-cookie-header |cw_sid spec
              assert= |Set-Cookie $ :name hdr
              assert= "|cw_sid=tok123; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax" $ :value hdr
              assert= "|cw_sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" $ :value clr
            :tags $ #{} :pure
        'split-raw-path $ %{} 'CodeEntry
          :doc "|Split a raw request target into (Tuple clean-path raw-query), stripping any fragment and normalizing empty path to '/'."
          :code $ quote $ defn split-raw-path (raw)
            let
                without-frag $ match (.split-once raw |#)
                  (:some pair)
                    .unwrap-or (.get pair 0) raw
                  (:none) raw
              match (.split-once without-frag |?)
                (:some pair)
                  let
                      p $ .unwrap-or (.get pair 0) |
                      q $ .unwrap-or (.get pair 1) |
                    []
                      if (.empty? p) |/ p
                      , q
                (:none)
                  []
                    if (.empty? without-frag) |/ without-frag
                    , |
          :schema $ quote $ Fn String
            -> $ Tuple String String
        'text-response $ %{} 'CodeEntry (:doc "|Build a text/plain; charset=utf-8 HttpResponse.")
          :code $ quote $ defn text-response (status text)
            HttpResponse :status status :headers
              [] $ make-header |Content-Type "|text/plain; charset=utf-8"
              , :body $ HttpBody :text text
          :schema $ quote $ Fn UInt16 String (-> HttpResponse)
        'to-uint32-clamped $ %{} 'CodeEntry
          :doc "|Clamp an integer Number into UInt32 range 0..=4294967295."
          :code $ quote $ defn to-uint32-clamped (n)
            if (<= n 0) (assert-type 0 UInt32)
              match
                number->uint32 $ floor n
                (:ok u) u
                (:err _) (assert-type 4294967295 UInt32)
          :schema $ quote $ Fn Number (-> UInt32)
          :tags $ #{} :internal
        'too-many-requests $ %{} 'CodeEntry (:doc "|Construct a 429 too_many_requests ApiError.")
          :code $ quote $ defn too-many-requests (message)
            ApiError :status (assert-type 429 UInt16) :code |too_many_requests :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
          :tests $ [] $ %{} 'TestEntry (:name |status-429-envelope)
            :code $ quote $ let
                err $ calcit.web.http/too-many-requests "|rate limit exceeded"
              assert= 429 $ :status err
              assert= |too_many_requests $ :code err
            :tags $ #{} :pure
        'trim-cookie-ws $ %{} 'CodeEntry
          :doc "|Trim optional ASCII spaces and tabs around a Cookie token."
          :code $ quote $ defn trim-cookie-ws (s)
            .trim (.trim s "| ") "|\t"
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'unauthorized $ %{} 'CodeEntry (:doc "|Construct a 401 unauthorized ApiError.")
          :code $ quote $ defn unauthorized (message)
            ApiError :status (assert-type 401 UInt16) :code |unauthorized :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'unprocessable $ %{} 'CodeEntry (:doc "|Construct a 422 unprocessable_entity ApiError.")
          :code $ quote $ defn unprocessable (message)
            ApiError :status (assert-type 422 UInt16) :code |unprocessable_entity :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'unsupported-media-type $ %{} 'CodeEntry
          :doc "|Construct a 415 unsupported_media_type ApiError."
          :code $ quote $ defn unsupported-media-type (message)
            ApiError :status (assert-type 415 UInt16) :code |unsupported_media_type :message message :request-id None
          :schema $ quote $ Fn String (-> ApiError)
        'with-error-request-id $ %{} 'CodeEntry (:doc "|Attach a request-id onto an ApiError.")
          :code $ quote $ defn with-error-request-id (err request-id)
            struct-with err $ :request-id $ Some request-id
          :schema $ quote $ Fn ApiError String (-> ApiError)
        'with-header $ %{} 'CodeEntry
          :doc "|Attach or replace a header on HttpResponse (multi-valued Set-Cookie headers are preserved and appended)."
          :code $ quote $ defn with-header (resp name value)
            let
                h $ make-header name value
                target $ ascii-lower $ :name h
                next-headers $ if (= target |set-cookie)
                  .append (:headers resp) h
                  let
                      kept $ .filter (:headers resp)
                        fn (existing)
                          not $ =
                            ascii-lower $ :name existing
                            , target
                    .append kept h
              struct-with resp $ :headers next-headers
          :schema $ quote $ Fn HttpResponse String String (-> HttpResponse)
        'with-headers $ %{} 'CodeEntry
          :doc "|Attach a list of HttpHeader entries onto HttpResponse."
          :code $ quote $ defn with-headers (resp extra-headers)
            foldl extra-headers resp $ fn (acc h)
              with-header acc (:name h) (:value h)
          :schema $ quote $ Fn HttpResponse (List HttpHeader) (-> HttpResponse)
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.http $ :require
          calcit.std.encoding :refer $ utf8-bytes->string
    'calcit.web.multipart $ %{} 'FileEntry
      :defs $ {}
        'DispositionMeta $ %{} 'CodeEntry
          :doc "|Validated Content-Disposition form-data field name and optional filename."
          :code $ quote $ defstruct DispositionMeta (:name String)
            :filename $ Option String
          :schema $ quote StructDef
          :tags $ #{} :internal
        'HeaderParam $ %{} 'CodeEntry
          :doc "|Parsed lowercased header parameter key-value pair."
          :code $ quote $ defstruct HeaderParam (:key String) (:value String)
          :schema $ quote StructDef
          :tags $ #{} :internal
        'MultipartPart $ %{} 'CodeEntry
          :doc "|Nominal RFC 7578 multipart/form-data part preserving raw binary Buffer payload alongside parsed field name, optional filename, optional Content-Type, and part headers."
          :code $ quote $ defstruct MultipartPart (:name String)
            :filename $ Option String
            :content-type $ Option String
            :headers $ List HttpHeader
            :data Buffer
          :schema $ quote StructDef
        'PartHeaderMeta $ %{} 'CodeEntry
          :doc "|Parsed multipart part header metadata prior to attaching binary Buffer payload."
          :code $ quote $ defstruct PartHeaderMeta (:name String)
            :filename $ Option String
            :content-type $ Option String
            :headers $ List HttpHeader
          :schema $ quote StructDef
          :tags $ #{} :internal
        'QuotedScanResult $ %{} 'CodeEntry
          :doc "|Unescaped quoted-string parameter value paired with next scan index."
          :code $ quote $ defstruct QuotedScanResult (:value String) (:next-idx Number)
          :schema $ quote StructDef
          :tags $ #{} :internal
        'collect-part-headers-named-loop $ %{} 'CodeEntry
          :doc "|Collect all header values matching target-lower (ASCII case-insensitive)."
          :code $ quote $ defn collect-part-headers-named-loop (headers idx len target-lower acc)
            if (>= idx len) acc $ match (.get headers idx)
              (:none) acc
              (:some h)
                if
                  =
                    ascii-lower $ :name h
                    , target-lower
                  recur headers (+ idx 1) len target-lower $ .append acc $ :value h
                  recur headers (+ idx 1) len target-lower acc
          :schema $ quote $ Fn (List HttpHeader) Number Number String (List String)
            -> $ List String
          :tags $ #{} :internal
        'concat-buffers $ %{} 'CodeEntry
          :doc "|Concatenate a list of binary Buffers losslessly via hexadecimal framing."
          :code $ quote $ defn concat-buffers (buffers)
            let
                joined-hex $ foldl buffers | $ fn (acc b)
                  str acc $ buffer->hex b
              if (.empty? joined-hex)
                Result :ok $ &buffer
                try-parse-cirru-edn-as (str "|buf " joined-hex) Buffer
          :schema $ quote $ Fn (List Buffer)
            -> $ Result Buffer String
          :tags $ #{} :internal
        'contains-crlf? $ %{} 'CodeEntry (:doc "|Check whether string contains CR or LF.")
          :code $ quote $ defn contains-crlf? (s)
            or (.includes? s "|") (.includes? s "|\n")
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'extract-multipart-boundary $ %{} 'CodeEntry
          :doc "|Extract and validate RFC 2046/7578 boundary from Content-Type: multipart/form-data; boundary=... (case-insensitive media type, supporting unquoted and quoted boundaries of 1..=70 printable ASCII characters)."
          :code $ quote $ defn extract-multipart-boundary (raw-content-type)
            match (.split-once raw-content-type |;)
              (:none)
                let
                    essence $ ascii-lower $ trim-ows raw-content-type
                  if (= essence |multipart/form-data)
                    Result :err "|multipart/form-data Content-Type is missing boundary parameter"
                    Result :err "|Content-Type must be multipart/form-data"
              (:some pair)
                let
                    essence $ ascii-lower $ trim-ows
                      .unwrap-or (.get pair 0) |
                    params-raw $ .unwrap-or (.get pair 1) |
                  if
                    not $ = essence |multipart/form-data
                    Result :err "|Content-Type must be multipart/form-data"
                    match (parse-media-params params-raw)
                      (:err msg) (Result :err msg)
                      (:ok params)
                        let
                            boundaries $ find-all-param-values-loop params 0 (.len params) |boundary $ []
                          cond
                              = (.len boundaries) 0
                              Result :err "|multipart/form-data Content-Type is missing boundary parameter"
                            (> (.len boundaries) 1)
                              Result :err "|duplicate boundary parameter in Content-Type"
                            true $ validate-boundary $ .unwrap-or (.get boundaries 0) |
          :schema $ quote $ Fn String
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry
            :name |unquoted-quoted-case-insensitive-and-rfc2046-bounds
            :code $ quote $ let
                b70 $ .repeat |a 70
                b71 $ .repeat |a 71
              assert= (Result :ok |----WebKitFormBoundary7MA4YWxkTrZu0gW)
                calcit.web.multipart/extract-multipart-boundary "|multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW"
              assert= (Result :ok |gc0p4Jq0M2Yt08jU534c0p)
                calcit.web.multipart/extract-multipart-boundary "|Multipart/Form-Data; charset=utf-8; BOUNDARY=\"gc0p4Jq0M2Yt08jU534c0p\""
              assert= (Result :ok |b;with;semis) (calcit.web.multipart/extract-multipart-boundary "|multipart/form-data; boundary=\"b;with;semis\"")
              assert= (Result :ok b70)
                calcit.web.multipart/extract-multipart-boundary $ str "|multipart/form-data; boundary=" b70
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary |application/json
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary "|multipart/mixed; boundary=abc"
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary |multipart/form-data
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary "|multipart/form-data; boundary="
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary "|multipart/form-data; boundary=\"\""
              assert= true $ .err? $ calcit.web.multipart/extract-multipart-boundary (str "|multipart/form-data; boundary=" b71)
            :tags $ #{} :pure
        'extract-part-header-meta $ %{} 'CodeEntry
          :doc "|Parse multipart part header block into validated PartHeaderMeta."
          :code $ quote $ defn extract-part-header-meta (hdr-text)
            let
                lines $ .split hdr-text "|\n"
              match
                parse-header-lines-loop lines 0 (.len lines) ([])
                (:err msg) (Result :err msg)
                (:ok headers)
                  let
                      hlen $ .len headers
                      disps $ collect-part-headers-named-loop headers 0 hlen |content-disposition $ []
                      cts $ collect-part-headers-named-loop headers 0 hlen |content-type $ []
                    cond
                        = (.len disps) 0
                        Result :err "|multipart part missing Content-Disposition header"
                      (> (.len disps) 1)
                        Result :err "|multipart part has duplicate Content-Disposition headers"
                      (> (.len cts) 1)
                        Result :err "|multipart part has duplicate Content-Type headers"
                      true $ match
                        parse-disposition-header $ .unwrap-or (.get disps 0) |
                        (:err msg) (Result :err msg)
                        (:ok disp)
                          let
                              ct-opt $ if
                                = (.len cts) 1
                                let
                                    ct-val $ trim-ows $ .unwrap-or (.get cts 0) |
                                  if (.empty? ct-val) None $ Some ct-val
                                , None
                            Result :ok $ PartHeaderMeta :name (:name disp) :filename (:filename disp) :content-type ct-opt :headers headers
          :schema $ quote $ Fn String
            -> $ Result PartHeaderMeta String
          :tags $ #{} :internal
        'find-all-param-values-loop $ %{} 'CodeEntry
          :doc "|Collect all parameter values matching target-key."
          :code $ quote $ defn find-all-param-values-loop (params idx len target-key acc)
            if (>= idx len) acc $ match (.get params idx)
              (:none) acc
              (:some p)
                if
                  = (:key p) target-key
                  recur params (+ idx 1) len target-key $ .append acc $ :value p
                  recur params (+ idx 1) len target-key acc
          :schema $ quote $ Fn (List HeaderParam) Number Number String (List String)
            -> $ List String
          :tags $ #{} :internal
        'find-hex-aligned $ %{} 'CodeEntry
          :doc "|Locate first even-nibble byte-aligned occurrence of needle-hex within [start-byte, limit-bytes)."
          :code $ quote $ defn find-hex-aligned (haystack-hex needle-hex start-byte limit-bytes)
            let
                needle-bytes $ / (.len needle-hex) 2
              if
                > (+ start-byte needle-bytes) limit-bytes
                , None $ let
                    sub $ .slice haystack-hex (* 2 start-byte)
                      Some $ * 2 limit-bytes
                  match (.find-index sub needle-hex)
                    (:none) None
                    (:some rel-hex)
                      if
                        = 0 $ .rem rel-hex 2
                        Some $ + start-byte $ / rel-hex 2
                        recur haystack-hex needle-hex
                          + start-byte $ / (+ rel-hex 1) 2
                          , limit-bytes
          :schema $ quote $ Fn String String Number Number
            -> $ Option Number
          :tags $ #{} :internal
        'find-part $ %{} 'CodeEntry
          :doc "|Return the first MultipartPart whose :name equals name."
          :code $ quote $ defn find-part (parts name)
            find-part-loop parts 0 (.len parts) name
          :schema $ quote $ Fn (List MultipartPart) String
            -> $ Option MultipartPart
          :tests $ [] $ %{} 'TestEntry (:name |first-matching-part-or-none)
            :code $ quote $ let
                p1 $ calcit.web.multipart/MultipartPart :name |tag :filename None :content-type None :headers ([]) :data $ .to-utf8-bytes |first
                p2 $ calcit.web.multipart/MultipartPart :name |tag :filename None :content-type None :headers ([]) :data $ .to-utf8-bytes |second
                parts $ [] p1 p2
              assert= (Some p1) (calcit.web.multipart/find-part parts |tag)
              assert= None $ calcit.web.multipart/find-part parts |missing
            :tags $ #{} :pure
        'find-part-loop $ %{} 'CodeEntry
          :doc "|Tail-recursive scan locating the first MultipartPart matching target-name."
          :code $ quote $ defn find-part-loop (parts idx len target-name)
            if (>= idx len) None $ match (.get parts idx)
              (:none) None
              (:some p)
                if
                  = (:name p) target-name
                  Some p
                  recur parts (+ idx 1) len target-name
          :schema $ quote $ Fn (List MultipartPart) Number Number String
            -> $ Option MultipartPart
          :tags $ #{} :internal
        'find-parts $ %{} 'CodeEntry
          :doc "|Return all MultipartPart entries whose :name equals name in wire order."
          :code $ quote $ defn find-parts (parts name)
            .filter parts $ fn (p)
              = (:name p) name
          :schema $ quote $ Fn (List MultipartPart) String
            -> $ List MultipartPart
          :tests $ [] $ %{} 'TestEntry (:name |all-matching-parts-in-order)
            :code $ quote $ let
                p1 $ calcit.web.multipart/MultipartPart :name |file :filename (Some |a.txt) :content-type None :headers ([]) :data $ .to-utf8-bytes |a
                p2 $ calcit.web.multipart/MultipartPart :name |title :filename None :content-type None :headers ([]) :data $ .to-utf8-bytes |doc
                p3 $ calcit.web.multipart/MultipartPart :name |file :filename (Some |b.txt) :content-type None :headers ([]) :data $ .to-utf8-bytes |b
                matched $ calcit.web.multipart/find-parts ([] p1 p2 p3) |file
              assert= ([] p1 p3) matched
            :tags $ #{} :pure
        'hex-matches-at? $ %{} 'CodeEntry
          :doc "|Check whether needle-hex matches haystack-hex at exact byte offset byte-pos."
          :code $ quote $ defn hex-matches-at? (haystack-hex needle-hex byte-pos total-bytes)
            let
                needle-bytes $ / (.len needle-hex) 2
              if
                or (< byte-pos 0)
                  > (+ byte-pos needle-bytes) total-bytes
                , false $ =
                  .slice haystack-hex (* 2 byte-pos)
                    Some $ * 2 $ + byte-pos needle-bytes
                  , needle-hex
          :schema $ quote $ Fn String String Number Number (-> Bool)
          :tags $ #{} :internal
        'invalid-header-name-char-loop $ %{} 'CodeEntry
          :doc "|Check whether string contains characters disallowed in header or parameter names."
          :code $ quote $ defn invalid-header-name-char-loop (s idx len)
            if (>= idx len) false $ let
                ch $ .slice s idx $ Some (+ idx 1)
                c $ .get-char-code ch
              if
                or (<= c 32) (>= c 127) (= c 34) (= c 58) (= c 59) (= c 61) (= c 92)
                , true $ recur s (+ idx 1) len
          :schema $ quote $ Fn String Number Number (-> Bool)
          :tags $ #{} :internal
        'invalid-unquoted-val-char-loop $ %{} 'CodeEntry
          :doc "|Check whether an unquoted parameter value contains whitespace, quotes, semicolons, backslashes, or control characters."
          :code $ quote $ defn invalid-unquoted-val-char-loop (s idx len)
            if (>= idx len) false $ let
                ch $ .slice s idx $ Some (+ idx 1)
                c $ .get-char-code ch
              if
                or (<= c 32) (>= c 127) (= c 34) (= c 59) (= c 92)
                , true $ recur s (+ idx 1) len
          :schema $ quote $ Fn String Number Number (-> Bool)
          :tags $ #{} :internal
        'multipart-essence? $ %{} 'CodeEntry
          :doc "|Check whether Content-Type media essence is multipart/form-data (ASCII case-insensitive)."
          :code $ quote $ defn multipart-essence? (raw-ct)
            let
                first-seg $ match (.split-once raw-ct |;)
                  (:some pair)
                    .unwrap-or (.get pair 0) |
                  (:none) raw-ct
              =
                ascii-lower $ trim-ows first-seg
                , |multipart/form-data
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'ows-char? $ %{} 'CodeEntry
          :doc "|Check whether single-char string is HTTP optional whitespace (SP or HTAB)."
          :code $ quote $ defn ows-char? (ch)
            or (= ch "| ") (= ch "|\t")
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'parse-disposition-header $ %{} 'CodeEntry
          :doc "|Validate RFC 7578 Content-Disposition: form-data; name=\"...\"; filename=\"...\"."
          :code $ quote $ defn parse-disposition-header (raw-disp)
            match (.split-once raw-disp |;)
              (:none)
                Result :err "|Content-Disposition must be form-data with name parameter"
              (:some pair)
                let
                    disp-type $ ascii-lower $ trim-ows
                      .unwrap-or (.get pair 0) |
                    params-raw $ .unwrap-or (.get pair 1) |
                  if
                    not $ = disp-type |form-data
                    Result :err "|Content-Disposition must be form-data"
                    match (parse-media-params params-raw)
                      (:err msg) (Result :err msg)
                      (:ok params)
                        let
                            names $ find-all-param-values-loop params 0 (.len params) |name $ []
                            filenames $ find-all-param-values-loop params 0 (.len params) |filename $ []
                          cond
                              = (.len names) 0
                              Result :err "|Content-Disposition missing 'name' parameter"
                            (> (.len names) 1)
                              Result :err "|Content-Disposition has duplicate 'name' parameters"
                            (> (.len filenames) 1)
                              Result :err "|Content-Disposition has duplicate 'filename' parameters"
                            true $ let
                                field-name $ .unwrap-or (.get names 0) |
                              if (.empty? field-name)
                                Result :err "|Content-Disposition 'name' parameter must not be empty"
                                let
                                    filename-opt $ if
                                      = (.len filenames) 1
                                      .get filenames 0
                                      , None
                                  Result :ok $ DispositionMeta :name field-name :filename filename-opt
          :schema $ quote $ Fn String
            -> $ Result DispositionMeta String
          :tags $ #{} :internal
        'parse-header-lines-loop $ %{} 'CodeEntry
          :doc "|Parse CRLF-delimited part header lines into List<HttpHeader>."
          :code $ quote $ defn parse-header-lines-loop (lines idx len acc)
            if (>= idx len) (Result :ok acc)
              match (.get lines idx)
                (:none) (Result :ok acc)
                (:some line)
                  match (.split-once line |:)
                    (:none)
                      Result :err "|malformed multipart part header line (missing ':')"
                    (:some pair)
                      let
                          raw-name $ trim-ows $ .unwrap-or (.get pair 0) |
                          raw-val $ trim-ows $ .unwrap-or (.get pair 1) |
                        if
                          or (.empty? raw-name)
                            invalid-header-name-char-loop raw-name 0 $ .len raw-name
                          Result :err "|invalid multipart part header name"
                          recur lines (+ idx 1) len $ .append acc $ make-header raw-name raw-val
          :schema $ quote $ Fn (List String) Number Number (List HttpHeader)
            -> $ Result (List HttpHeader) String
          :tags $ #{} :internal
        'parse-media-params $ %{} 'CodeEntry
          :doc "|Parse semicolon-delimited media-type or Content-Disposition parameters."
          :code $ quote $ defn parse-media-params (params-raw)
            parse-media-params-loop params-raw 0 (.len params-raw) ([])
          :schema $ quote $ Fn String
            -> $ Result (List HeaderParam) String
          :tags $ #{} :internal
        'parse-media-params-loop $ %{} 'CodeEntry
          :doc "|Quote-aware semicolon-delimited header parameter parser loop."
          :code $ quote $ defn parse-media-params-loop (s idx len acc)
            let
                i1 $ skip-ows s idx len
              if (>= i1 len) (Result :ok acc)
                if
                  =
                    .slice s i1 $ Some $ + i1 1
                    , |;
                  recur s (+ i1 1) len acc
                  let
                      eq-idx $ scan-until-eq-or-semi s i1 len
                    if
                      or (>= eq-idx len)
                        not $ =
                          .slice s eq-idx $ Some $ + eq-idx 1
                          , |=
                      Result :err "|malformed header parameter (expected '=')"
                      let
                          raw-key $ trim-ows $ .slice s i1 (Some eq-idx)
                        if
                          or (.empty? raw-key)
                            invalid-header-name-char-loop raw-key 0 $ .len raw-key
                          Result :err "|invalid header parameter name"
                          let
                              key $ ascii-lower raw-key
                              val-start $ skip-ows s (+ eq-idx 1) len
                            if (>= val-start len)
                              Result :err $ str "|empty value for header parameter '" key |'
                              if
                                =
                                  .slice s val-start $ Some $ + val-start 1
                                  , "|\""
                                match
                                  scan-quoted-param s (+ val-start 1) len |
                                  (:err msg) (Result :err msg)
                                  (:ok q-res)
                                    recur s (:next-idx q-res) len $ .append acc $ HeaderParam :key key :value (:value q-res)
                                let
                                    semi-idx $ scan-until-semi s val-start len
                                    raw-val $ trim-ows $ .slice s val-start (Some semi-idx)
                                  if
                                    or (.empty? raw-val)
                                      invalid-unquoted-val-char-loop raw-val 0 $ .len raw-val
                                    Result :err $ str "|invalid unquoted value for header parameter '" key |'
                                    let
                                        next-i $ if (< semi-idx len) (+ semi-idx 1) len
                                      recur s next-i len $ .append acc $ HeaderParam :key key :value raw-val
          :schema $ quote $ Fn String Number Number (List HeaderParam)
            -> $ Result (List HeaderParam) String
          :tags $ #{} :internal
        'parse-multipart-bytes $ %{} 'CodeEntry
          :doc "|Parse an RFC 7578 multipart/form-data Buffer using binary-safe byte slicing, preserving raw non-UTF-8 bytes in :data and enforcing max-parts."
          :code $ quote $ defn parse-multipart-bytes (body-buf boundary max-parts)
            match (validate-boundary boundary)
              (:err msg) (Result :err msg)
              (:ok valid-b)
                let
                    total-bytes $ .len body-buf
                  if (= total-bytes 0) (Result :err "|multipart body is empty")
                    let
                        body-hex $ buffer->hex body-buf
                        dash-b-buf $ .to-utf8-bytes $ str |-- valid-b
                        dash-b-hex $ buffer->hex dash-b-buf
                        dash-b-len $ .len dash-b-buf
                        crlf-dash-b-hex $ str |0d0a dash-b-hex
                        first-pos-opt $ if (hex-matches-at? body-hex dash-b-hex 0 total-bytes) (Some dash-b-len)
                          match (find-hex-aligned body-hex crlf-dash-b-hex 0 total-bytes)
                            (:some idx)
                              Some $ + idx $ + 2 dash-b-len
                            (:none) None
                      match first-pos-opt
                        (:none) (Result :err "|multipart body missing opening boundary")
                        (:some first-pos)
                          parse-multipart-parts-loop body-hex total-bytes dash-b-hex dash-b-len crlf-dash-b-hex first-pos max-parts $ []
          :schema $ quote $ Fn Buffer String UInt32
            -> $ Result (List MultipartPart) String
          :tests $ [] $ %{} 'TestEntry
            :name |binary-safe-png-bytes-quoted-boundary-multi-file-and-limits
            :code $ quote $ let
                png-bytes $ &buffer 0x89 0x50 0x4e 0x47 0x00 0xff
                b-tok |gc0p4Jq0M2Yt08jU534c0p
                wire-res $ calcit.web.multipart/concat-buffers $ []
                  .to-utf8-bytes $ str |-- b-tok "|\nContent-Disposition: form-data; name=\"title\"\n\n你好 WASI\n--" b-tok "|\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.png\"\nContent-Type: image/png\n\n"
                  , png-bytes
                    .to-utf8-bytes $ str "|\n--" b-tok "|\nContent-Disposition: form-data; name=\"file\"; filename=\"second.bin\"\nContent-Type: application/octet-stream\n\n"
                    &buffer 0x02 0xd0 0x00 0xfe
                    .to-utf8-bytes $ str "|\n--" b-tok "|--\n"
                unclosed-buf $ .to-utf8-bytes "|--b1\nContent-Disposition: form-data; name=\"a\"\n\nhello\n"
              match wire-res
                (:err e) (raise e)
                (:ok wire-buf)
                  do
                    match
                      calcit.web.multipart/parse-multipart-bytes wire-buf b-tok $ assert-type 8 UInt32
                      (:err e) (raise e)
                      (:ok parts)
                        do
                          assert= 3 $ .len parts
                          match (calcit.web.multipart/find-part parts |title)
                            (:none) (raise "|expected title part")
                            (:some tp)
                              do
                                assert= None $ :filename tp
                                assert= (Result :ok "|你好 WASI") (calcit.web.multipart/part-text tp)
                          let
                              files $ calcit.web.multipart/find-parts parts |file
                            assert= 2 $ .len files
                            match (.get files 0)
                              (:none) (raise "|expected first file")
                              (:some f0)
                                do
                                  assert= (Some |sample.png) (:filename f0)
                                  assert= (Some |image/png) (:content-type f0)
                                  assert= png-bytes $ :data f0
                                  assert= 6 $ .len $ :data f0
                            match (.get files 1)
                              (:none) (raise "|expected second file")
                              (:some f1)
                                do
                                  assert= (Some |second.bin) (:filename f1)
                                  assert= (&buffer 0x02 0xd0 0x00 0xfe) (:data f1)
                    assert= true $ .err? $ calcit.web.multipart/parse-multipart-bytes wire-buf b-tok (assert-type 2 UInt32)
                    assert= true $ .err? $ calcit.web.multipart/parse-multipart-bytes unclosed-buf |b1 (assert-type 8 UInt32)
            :tags $ #{} :pure
        'parse-multipart-parts-loop $ %{} 'CodeEntry
          :doc "|Binary-safe multipart encapsulation scanner loop over byte-aligned hex offsets."
          :code $ quote $ defn parse-multipart-parts-loop (body-hex total-bytes dash-b-hex dash-b-len crlf-dash-b-hex pos max-parts acc)
            if (hex-matches-at? body-hex |2d2d pos total-bytes)
              let
                  after-close $ skip-lwsp-bytes body-hex (+ pos 2) total-bytes
                if
                  or (= after-close total-bytes) (hex-matches-at? body-hex |0d0a after-close total-bytes)
                  Result :ok acc
                  Result :err "|malformed multipart closing boundary line"
              let
                  after-lwsp $ skip-lwsp-bytes body-hex pos total-bytes
                if
                  not $ hex-matches-at? body-hex |0d0a after-lwsp total-bytes
                  Result :err "|malformed multipart boundary line (expected CRLF)"
                  let
                      hdr-start $ + after-lwsp 2
                      next-count $ + (.len acc) 1
                    if (> next-count max-parts)
                      Result :err $ str "|multipart body exceeds max-parts limit of " $ .to-string max-parts
                      if (hex-matches-at? body-hex |0d0a hdr-start total-bytes)
                        Result :err "|multipart part missing Content-Disposition header"
                        match (find-hex-aligned body-hex |0d0a0d0a hdr-start total-bytes)
                          (:none)
                            Result :err "|multipart part headers missing CRLFCRLF terminator"
                          (:some hdr-end)
                            let
                                early-boundary? $ match (find-hex-aligned body-hex crlf-dash-b-hex hdr-start hdr-end)
                                  (:some _) true
                                  (:none) false
                              if early-boundary?
                                Result :err "|multipart part headers missing CRLFCRLF before next boundary"
                                let
                                    data-start $ + hdr-end 4
                                  match (find-hex-aligned body-hex crlf-dash-b-hex data-start total-bytes)
                                    (:none) (Result :err "|multipart body missing closing boundary")
                                    (:some data-end)
                                      let
                                          next-pos $ + data-end $ + 2 dash-b-len
                                        match (slice-buffer-hex body-hex hdr-start hdr-end)
                                          (:err msg) (Result :err msg)
                                          (:ok hdr-buf)
                                            match (.to-utf8 hdr-buf)
                                              (:err msg)
                                                Result :err $ str "|invalid UTF-8 in multipart part headers: " msg
                                              (:ok hdr-text)
                                                match (extract-part-header-meta hdr-text)
                                                  (:err msg) (Result :err msg)
                                                  (:ok meta)
                                                    match (slice-buffer-hex body-hex data-start data-end)
                                                      (:err msg) (Result :err msg)
                                                      (:ok data-buf)
                                                        let
                                                            part $ MultipartPart :name (:name meta) :filename (:filename meta) :content-type (:content-type meta) :headers (:headers meta) :data data-buf
                                                          recur body-hex total-bytes dash-b-hex dash-b-len crlf-dash-b-hex next-pos max-parts $ .append acc part
          :schema $ quote $ Fn String Number String Number String Number UInt32 (List MultipartPart)
            -> $ Result (List MultipartPart) String
          :tags $ #{} :internal
        'part-text $ %{} 'CodeEntry
          :doc "|Strictly decode a MultipartPart binary :data Buffer as UTF-8 text."
          :code $ quote $ defn part-text (part)
            .to-utf8 $ :data part
          :schema $ quote $ Fn MultipartPart
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |utf8-decode-and-invalid-binary-rejection)
            :code $ quote $ let
                txt-part $ calcit.web.multipart/MultipartPart :name |greeting :filename None :content-type None :headers ([]) :data $ .to-utf8-bytes "|你好 Multipart"
                bin-part $ calcit.web.multipart/MultipartPart :name |raw :filename (Some |a.png) :content-type (Some |image/png) :headers ([]) :data $ &buffer 0x89 0x50 0x4e 0x47 0x00 0xff
              assert= (Result :ok "|你好 Multipart") (calcit.web.multipart/part-text txt-part)
              assert= true $ .err? $ calcit.web.multipart/part-text bin-part
            :tags $ #{} :pure
        'read-multipart-body $ %{} 'CodeEntry
          :doc "|Validate Content-Type: multipart/form-data (415 on wrong media type), enforce max-bytes on :bytes and :text bodies (413), and parse up to max-parts binary-safe MultipartPart entries (400 on malformed boundary, framing, or Content-Disposition)."
          :code $ quote $ defn read-multipart-body (req max-bytes max-parts)
            match (header req |content-type)
              (:none)
                Result :err $ unsupported-media-type "|Content-Type must be multipart/form-data"
              (:some raw-ct)
                if
                  not $ multipart-essence? raw-ct
                  Result :err $ unsupported-media-type "|Content-Type must be multipart/form-data"
                  match (extract-multipart-boundary raw-ct)
                    (:err boundary-err)
                      Result :err $ bad-request $ str "|invalid multipart Content-Type: " boundary-err
                    (:ok boundary)
                      match (read-raw-body-bytes req max-bytes)
                        (:err api-err) (Result :err api-err)
                        (:ok body-buf)
                          match (parse-multipart-bytes body-buf boundary max-parts)
                            (:ok parts) (Result :ok parts)
                            (:err msg)
                              Result :err $ bad-request $ str "|invalid multipart/form-data body: " msg
          :schema $ quote $ Fn HttpRequest Number UInt32
            -> $ Result (List MultipartPart) ApiError
          :tests $ [] $ %{} 'TestEntry (:name |http-415-413-400-and-valid-multipart-request)
            :code $ quote $ let
                png-bytes $ &buffer 0x89 0x50 0x4e 0x47 0x00 0xff
                ct-quoted "|Multipart/Form-Data; boundary=\"quote-bound-01\""
                wire-res $ calcit.web.multipart/concat-buffers $ []
                  .to-utf8-bytes "|--quote-bound-01\nContent-Disposition: form-data; name=\"note\"\n\nhello\n--quote-bound-01\nContent-Disposition: form-data; name=\"blob\"; filename=\"p.png\"\nContent-Type: image/png\n\n"
                  , png-bytes (.to-utf8-bytes "|\n--quote-bound-01--\n")
              match wire-res
                (:err e) (raise e)
                (:ok wire-buf)
                  let
                      valid-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers
                        [] $ calcit.web.http/make-header |Content-Type ct-quoted
                        , :body $ HttpBody :bytes wire-buf
                      text-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers
                        [] $ calcit.web.http/make-header |Content-Type "|multipart/form-data; boundary=tb"
                        , :body $ HttpBody :text "|--tb\nContent-Disposition: form-data; name=\"k\"\n\nval\n--tb--\n"
                      json-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers
                        [] $ calcit.web.http/make-header |Content-Type |application/json
                        , :body $ HttpBody :text |{}
                      no-ct-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers ([]) :body $ HttpBody :bytes wire-buf
                      no-boundary-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers
                        [] $ calcit.web.http/make-header |Content-Type |multipart/form-data
                        , :body $ HttpBody :bytes wire-buf
                      unclosed-req $ HttpRequest :method (HttpMethod :post) :path |/upload :headers
                        [] $ calcit.web.http/make-header |Content-Type "|multipart/form-data; boundary=tb"
                        , :body $ HttpBody :text "|--tb\nContent-Disposition: form-data; name=\"k\"\n\nunterminated"
                    match
                      calcit.web.multipart/read-multipart-body valid-req 4096 $ assert-type 4 UInt32
                      (:err _)
                        raise "|expected valid binary multipart request to succeed"
                      (:ok parts)
                        do
                          assert= 2 $ .len parts
                          match (calcit.web.multipart/find-part parts |blob)
                            (:none) (raise "|expected blob part")
                            (:some bp)
                              assert= png-bytes $ :data bp
                    match
                      calcit.web.multipart/read-multipart-body valid-req 32 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected :bytes overflow to return 413")
                      (:err err)
                        assert= 413 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body text-req 10 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected :text overflow to return 413")
                      (:err err)
                        assert= 413 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body valid-req 4096 $ assert-type 1 UInt32
                      (:ok _) (raise "|expected max-parts exceeded to return 400")
                      (:err err)
                        assert= 400 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body json-req 4096 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected application/json to return 415")
                      (:err err)
                        assert= 415 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body no-ct-req 4096 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected missing Content-Type to return 415")
                      (:err err)
                        assert= 415 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body no-boundary-req 4096 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected missing boundary param to return 400")
                      (:err err)
                        assert= 400 $ :status err
                    match
                      calcit.web.multipart/read-multipart-body unclosed-req 4096 $ assert-type 4 UInt32
                      (:ok _) (raise "|expected missing closing boundary to return 400")
                      (:err err)
                        assert= 400 $ :status err
            :tags $ #{} :pure
        'read-raw-body-bytes $ %{} 'CodeEntry
          :doc "|Extract bounded raw Buffer from HttpRequest (:bytes, :text, or :empty), returning 413 ApiError when exceeding max-bytes."
          :code $ quote $ defn read-raw-body-bytes (req max-bytes)
            if (< max-bytes 0)
              Result :err $ payload-too-large "|request body exceeds max-bytes limit"
              match (:body req)
                (:empty)
                  Result :ok $ &buffer
                (:bytes buf)
                  if
                    > (.len buf) max-bytes
                    Result :err $ payload-too-large $ str "|request body exceeds " max-bytes "| bytes"
                    Result :ok buf
                (:text s)
                  if
                    > (.utf8-byte-count s) max-bytes
                    Result :err $ payload-too-large $ str "|request body exceeds " max-bytes "| bytes"
                    Result :ok $ .to-utf8-bytes s
          :schema $ quote $ Fn HttpRequest Number
            -> $ Result Buffer ApiError
          :tags $ #{} :internal
        'scan-quoted-param $ %{} 'CodeEntry
          :doc "|Parse an RFC 9110 quoted-string parameter value starting after opening quote."
          :code $ quote $ defn scan-quoted-param (s idx len acc)
            if (>= idx len) (Result :err "|unclosed quoted string in header parameter")
              let
                  ch $ .slice s idx $ Some (+ idx 1)
                cond
                    = ch |\
                    if
                      >= (+ idx 1) len
                      Result :err "|dangling escape in quoted header parameter"
                      let
                          esc $ .slice s (+ idx 1)
                            Some $ + idx 2
                        if (contains-crlf? esc) (Result :err "|CR/LF not allowed in quoted header parameter")
                          recur s (+ idx 2) len $ str acc esc
                  (= ch "|\"")
                    let
                        after-q $ skip-ows s (+ idx 1) len
                      if (>= after-q len)
                        Result :ok $ QuotedScanResult :value acc :next-idx after-q
                        if
                          =
                            .slice s after-q $ Some $ + after-q 1
                            , |;
                          Result :ok $ QuotedScanResult :value acc :next-idx $ + after-q 1
                          Result :err "|unexpected trailing characters after quoted header parameter"
                  true $ if (contains-crlf? ch) (Result :err "|CR/LF not allowed in quoted header parameter")
                    recur s (+ idx 1) len $ str acc ch
          :schema $ quote $ Fn String Number Number String
            -> $ Result QuotedScanResult String
          :tags $ #{} :internal
        'scan-until-eq-or-semi $ %{} 'CodeEntry (:doc "|Scan forward until '=' or ';' or end of string.")
          :code $ quote $ defn scan-until-eq-or-semi (s idx len)
            if (>= idx len) len $ let
                ch $ .slice s idx $ Some (+ idx 1)
              if
                or (= ch |=) (= ch |;)
                , idx $ recur s (+ idx 1) len
          :schema $ quote $ Fn String Number Number (-> Number)
          :tags $ #{} :internal
        'scan-until-semi $ %{} 'CodeEntry (:doc "|Scan forward until ';' or end of string.")
          :code $ quote $ defn scan-until-semi (s idx len)
            if (>= idx len) len $ let
                ch $ .slice s idx $ Some (+ idx 1)
              if (= ch |;) idx $ recur s (+ idx 1) len
          :schema $ quote $ Fn String Number Number (-> Number)
          :tags $ #{} :internal
        'skip-lwsp-bytes $ %{} 'CodeEntry
          :doc "|Advance byte offset past optional SP (0x20) or HTAB (0x09) bytes on a boundary line."
          :code $ quote $ defn skip-lwsp-bytes (haystack-hex byte-pos total-bytes)
            if (>= byte-pos total-bytes) total-bytes $ let
                b-hex $ .slice haystack-hex (* 2 byte-pos)
                  Some $ * 2 $ + byte-pos 1
              if
                or (= b-hex |20) (= b-hex |09)
                recur haystack-hex (+ byte-pos 1) total-bytes
                , byte-pos
          :schema $ quote $ Fn String Number Number (-> Number)
          :tags $ #{} :internal
        'skip-ows $ %{} 'CodeEntry
          :doc "|Advance index past HTTP optional whitespace (SP or HTAB)."
          :code $ quote $ defn skip-ows (s idx len)
            if (>= idx len) len $ let
                ch $ .slice s idx $ Some (+ idx 1)
              if (ows-char? ch)
                recur s (+ idx 1) len
                , idx
          :schema $ quote $ Fn String Number Number (-> Number)
          :tags $ #{} :internal
        'slice-buffer-hex $ %{} 'CodeEntry
          :doc "|Extract an exact raw binary Buffer slice [start-byte, end-byte) from lowercase hex representation."
          :code $ quote $ defn slice-buffer-hex (haystack-hex start-byte end-byte)
            if (<= end-byte start-byte)
              Result :ok $ &buffer
              let
                  sub-hex $ .slice haystack-hex (* 2 start-byte)
                    Some $ * 2 end-byte
                try-parse-cirru-edn-as (str "|buf " sub-hex) Buffer
          :schema $ quote $ Fn String Number Number
            -> $ Result Buffer String
          :tags $ #{} :internal
        'trim-ows $ %{} 'CodeEntry
          :doc "|Trim leading and trailing HTTP optional whitespace (SP and HTAB)."
          :code $ quote $ defn trim-ows (s)
            let
                len $ .len s
                start $ skip-ows s 0 len
                end $ trim-ows-end s len
              if (>= start end) | $ .slice s start $ Some end
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'trim-ows-end $ %{} 'CodeEntry
          :doc "|Find exclusive end index after stripping trailing SP and HTAB."
          :code $ quote $ defn trim-ows-end (s end-idx)
            if (<= end-idx 0) 0 $ let
                ch $ .slice s (- end-idx 1) (Some end-idx)
              if (ows-char? ch)
                recur s $ - end-idx 1
                , end-idx
          :schema $ quote $ Fn String Number (-> Number)
          :tags $ #{} :internal
        'validate-boundary $ %{} 'CodeEntry
          :doc "|Enforce RFC 2046 §5.1.1 multipart boundary constraints (1..=70 printable ASCII chars, no trailing space)."
          :code $ quote $ defn validate-boundary (boundary)
            cond
                .empty? boundary
                Result :err "|multipart boundary must not be empty"
              (or (> (.len boundary) 70) (> (.utf8-byte-count boundary) 70))
                Result :err "|multipart boundary exceeds RFC 2046 70-character limit"
              (.ends-with? boundary "| ") (Result :err "|multipart boundary must not end with space")
              (not (validate-boundary-chars-loop boundary 0 (.len boundary)))
                Result :err "|multipart boundary contains non-printable or non-ASCII characters"
              true $ Result :ok boundary
          :schema $ quote $ Fn String
            -> $ Result String String
          :tags $ #{} :internal
        'validate-boundary-chars-loop $ %{} 'CodeEntry
          :doc "|Verify all boundary characters are printable US-ASCII (32..=126)."
          :code $ quote $ defn validate-boundary-chars-loop (b idx len)
            if (>= idx len) true $ let
                ch $ .slice b idx $ Some (+ idx 1)
                c $ .get-char-code ch
              if
                and (>= c 32) (<= c 126)
                recur b (+ idx 1) len
                , false
          :schema $ quote $ Fn String Number Number (-> Bool)
          :tags $ #{} :internal
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.multipart $ :require
          calcit.web.http :refer $ ApiError ascii-lower bad-request header make-header payload-too-large unsupported-media-type
          calcit.web.auth :refer $ buffer->hex
    'calcit.web.router $ %{} 'FileEntry
      :defs $ {}
        'CorsConfig $ %{} 'CodeEntry
          :doc "|Configuration for cors-middleware preflight and response headers."
          :code $ quote $ defstruct CorsConfig
            :allowed-origins $ List String
            :allowed-methods $ List String
            :allowed-headers $ List String
            :exposed-headers $ List String
            :allow-credentials Bool
            :max-age-seconds Number
          :schema $ quote StructDef
        'Route $ %{} 'CodeEntry
          :doc "|Typed HTTP route binding an HttpMethod and segment pattern to a WebContext handler."
          :code $ quote $ defstruct Route (:method HttpMethod) (:pattern String)
            :handler $ Fn WebContext (-> HttpResponse) (:features :io)
          :schema $ quote StructDef
        'RouteMatch $ %{} 'CodeEntry
          :doc "|Matched Route paired with its captured path parameters."
          :code $ quote $ defstruct RouteMatch (:route Route)
            :params $ Map String String
          :schema $ quote StructDef
          :tags $ #{} :internal
        'WebContext $ %{} 'CodeEntry
          :doc "|Per-request routing, query, parameter, trace, and authentication context."
          :code $ quote $ defstruct WebContext (:request HttpRequest) (:method HttpMethod) (:path String) (:raw-query String)
            :query $ Map String $ List String
            :params $ Map String String
            :request-id String
            :principal $ Option AuthPrincipal
          :schema $ quote StructDef
        'apply-middlewares $ %{} 'CodeEntry
          :doc "|Compose a list of middlewares around a base WebContext handler (outermost middleware first)."
          :code $ quote $ defn apply-middlewares (middlewares base-handler)
            foldl (.reverse middlewares) base-handler $ fn (next mw)
              fn (ctx)
                fn-type $ Fn WebContext (-> HttpResponse) (:features :io)
                mw ctx next
          :schema $ quote $ Fn
            List $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
            Fn WebContext (-> HttpResponse) (:features :io)
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
        'attach-cors-base-headers $ %{} 'CodeEntry
          :doc "|Attach Access-Control-Allow-Origin, Vary: Origin, credentials, and exposed headers."
          :code $ quote $ defn attach-cors-base-headers (resp cfg allow-origin)
            let
                r1 $ with-header resp |Access-Control-Allow-Origin allow-origin
                r2 $ with-header r1 |Vary |Origin
                r3 $ if (:allow-credentials cfg) (with-header r2 |Access-Control-Allow-Credentials |true) r2
              if
                .empty? $ :exposed-headers cfg
                , r3 $ with-header r3 |Access-Control-Expose-Headers $ join-strings (:exposed-headers cfg) "|, "
          :schema $ quote $ Fn HttpResponse CorsConfig String (-> HttpResponse)
          :tags $ #{} :internal
        'authed-handler $ %{} 'CodeEntry
          :doc "|Adapt an authenticated WebContext + AuthPrincipal -> Result<HttpResponse, ApiError> handler into a Route handler, returning 401 unauthorized if :principal is missing and rendering (:err api-err) via error-response with :request-id attached."
          :code $ quote $ defn authed-handler (f)
            fn (ctx)
              fn-type $ Fn WebContext (-> HttpResponse) (:features :io)
              match (:principal ctx)
                (:none) (unauthorized-bearer-response ctx "|authentication required")
                (:some principal)
                  match (f ctx principal)
                    (:ok resp) resp
                    (:err api-err)
                      error-response $ with-error-request-id api-err $ :request-id ctx
          :schema $ quote $ Fn
            Fn WebContext AuthPrincipal
              -> $ Result HttpResponse calcit.web.http/ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tests $ [] $ %{} 'TestEntry (:name |missing-principal-ok-and-err)
            :code $ quote $ let
                handler $ calcit.web.router/authed-handler $ fn (ctx principal)
                  fn-type $ Fn WebContext AuthPrincipal
                    -> $ Result HttpResponse calcit.web.http/ApiError
                    :features :io
                  let?
                      item-id $ calcit.web.http/or-not-found (calcit.web.router/route-param ctx |id) "|item not found"
                    Result :ok $ calcit.web.http/ok-json $ JsonValue :object
                      {}
                        |subject $ JsonValue :string $ :subject principal
                        |id $ JsonValue :string item-id
                req $ HttpRequest :method (HttpMethod :get) :path |/api/items/42 :headers ([]) :body $ HttpBody :empty
                unauth-ctx $ calcit.web.router/WebContext :request req :method (HttpMethod :get) :path |/api/items/42 :raw-query | :query ({}) :params
                  {} $ |id |42
                  , :request-id |req-401 :principal None
                unauth-resp $ handler unauth-ctx
                principal $ calcit.web.auth/AuthPrincipal :subject |ada :roles ([] |user) :issued-at-ms 1000 :expires-at-ms 2000 :session-id |sid-1
                ok-ctx $ calcit.web.router/WebContext :request req :method (HttpMethod :get) :path |/api/items/42 :raw-query | :query ({}) :params
                  {} $ |id |42
                  , :request-id |req-200 :principal $ Some principal
                ok-resp $ handler ok-ctx
                miss-ctx $ calcit.web.router/WebContext :request req :method (HttpMethod :get) :path |/api/items :raw-query | :query ({}) :params ({}) :request-id |req-404 :principal $ Some principal
                miss-resp $ handler miss-ctx
              assert= 401 $ :status unauth-resp
              assert= (Some |req-401)
                .foldl (:headers unauth-resp) None $ fn (acc h)
                  if
                    = (:name h) |X-Request-Id
                    Some $ :value h
                    , acc
              assert= 200 $ :status ok-resp
              assert= 404 $ :status miss-resp
              assert= (Some |req-404)
                .foldl (:headers miss-resp) None $ fn (acc h)
                  if
                    = (:name h) |X-Request-Id
                    Some $ :value h
                    , acc
            :tags $ #{} :pure
        'bearer-jwt-hs256-middleware $ %{} 'CodeEntry
          :doc "|Middleware verifying Authorization: Bearer <HS256-JWT> against unix-time-ms and populating :principal."
          :code $ quote $ defn bearer-jwt-hs256-middleware (secret)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              match
                extract-bearer-token $ :request ctx
                (:none) (unauthorized-bearer-response ctx "|missing Authorization Bearer token")
                (:some jwt)
                  match
                    verify-jwt-hs256 secret jwt $ unix-time-ms
                    (:ok principal)
                      next $ struct-with ctx $ :principal (Some principal)
                    (:err msg) (unauthorized-bearer-response ctx msg)
          :schema $ quote $ Fn Buffer
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'bearer-or-cookie-auth-middleware $ %{} 'CodeEntry
          :doc "|Middleware authenticating either Authorization: Bearer <HS256-JWT> or an encrypted ChaCha20-Poly1305 session cookie."
          :code $ quote $ defn bearer-or-cookie-auth-middleware (jwt-secret cookie-key32 cookie-name)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              match
                extract-bearer-token $ :request ctx
                (:some jwt)
                  match
                    verify-jwt-hs256 jwt-secret jwt $ unix-time-ms
                    (:ok principal)
                      next $ struct-with ctx $ :principal (Some principal)
                    (:err msg) (unauthorized-bearer-response ctx msg)
                (:none)
                  let
                      cookies $ parse-cookies $ :request ctx
                    match (.get cookies cookie-name)
                      (:none) (unauthorized-bearer-response ctx "|authentication required")
                      (:some sess-tok)
                        match
                          open-session cookie-key32 cookie-name sess-tok $ unix-time-ms
                          (:ok principal)
                            next $ struct-with ctx $ :principal (Some principal)
                          (:err msg)
                            error-response $ with-error-request-id (unauthorized msg) (:request-id ctx)
          :schema $ quote $ Fn Buffer Buffer String
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'clamp-log-str $ %{} 'CodeEntry (:doc "|Clamp a log string field to max-len characters.")
          :code $ quote $ defn clamp-log-str (s max-len)
            if
              > (.len s) max-len
              .slice s 0 $ Some max-len
              , s
          :schema $ quote $ Fn String Number (-> String)
          :tags $ #{} :internal
        'client-error-route $ %{} 'CodeEntry
          :doc "|Reusable POST /api/client-error route that validates and logs frontend runtime errors under app=<host-app>-web and layer=frontend."
          :code $ quote $ defn client-error-route ()
            Route :method (HttpMethod :post) :pattern |/api/client-error :handler $ result-handler $ fn (ctx)
              fn-type $ Fn WebContext
                -> $ Result HttpResponse calcit.web.http/ApiError
                :features :io
              let?
                  doc $ read-json-body (:request ctx) 4096
                  obj $ require-json-object doc
                  raw-kind $ json-opt-str obj |kind |js_error
                  raw-msg $ json-opt-str obj |message |unknown
                  raw-src $ json-opt-str obj |source |
                  raw-stack $ json-opt-str obj |stack |
                  raw-url $ json-opt-str obj |url |
                  raw-ua $ json-opt-str obj |ua |
                let
                    req-host $ resolve-request-host $ :request ctx
                    base-app $ host->app-name req-host
                    web-app $ str base-app |-web
                    kind $ clamp-log-str raw-kind 40
                    err-msg $ clamp-log-str raw-msg 500
                    err-src $ clamp-log-str raw-src 200
                    err-stack $ clamp-log-str raw-stack 1500
                    page-url $ clamp-log-str raw-url 300
                    ua-str $ clamp-log-str
                      if (.empty? raw-ua)
                        .unwrap-or
                          header (:request ctx) |user-agent
                          , |
                        , raw-ua
                      , 200
                    log-doc $ JsonValue :object $ {}
                      |level $ JsonValue :string |error
                      |layer $ JsonValue :string |frontend
                      |msg $ JsonValue :string |client_error
                      |app $ JsonValue :string web-app
                      |host $ JsonValue :string req-host
                      |request_id $ JsonValue :string $ :request-id ctx
                      |kind $ JsonValue :string kind
                      |error_message $ JsonValue :string err-msg
                      |error_source $ JsonValue :string err-src
                      |error_stack $ JsonValue :string err-stack
                      |page_url $ JsonValue :string page-url
                      |user_agent $ JsonValue :string ua-str
                  eprintln $ .to-json log-doc
                  Result :ok $ no-content-response
          :schema $ quote $ Fn (-> Route)
          :tests $ [] $ %{} 'TestEntry (:name |frontend-error-ingestion-and-limits)
            :code $ quote $ let
                routes $ [] $ calcit.web.router/client-error-route
                ok-body $ .to-json $ JsonValue :object
                  {}
                    |kind $ JsonValue :string |js_error
                    |message $ JsonValue :string "|TypeError: undefined is not a function"
                    |source $ JsonValue :string |index.js:42
                    |url $ JsonValue :string |https://timegrass.topix.im/
                ok-req $ HttpRequest :method (HttpMethod :post) :path |/api/client-error :headers
                  [] (calcit.web.http/make-header |Host |timegrass.topix.im) (calcit.web.http/make-header |content-type |application/json)
                  , :body $ HttpBody :text ok-body
                bad-req $ HttpRequest :method (HttpMethod :post) :path |/api/client-error :headers
                  [] $ calcit.web.http/make-header |Host |timegrass.topix.im
                  , :body $ HttpBody :text |not-json
                ok-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes ok-req
                bad-resp $ .unwrap $ calcit.web.router/serve-http ([]) routes bad-req
              assert= (assert-type 204 UInt16) (:status ok-resp)
              assert= (assert-type 400 UInt16) (:status bad-resp)
            :tags $ #{} :io
        'collect-allowed-methods $ %{} 'CodeEntry
          :doc "|Collect deduplicated uppercase HTTP methods registered for a matching path."
          :code $ quote $ defn collect-allowed-methods (routes path)
            let
                init $ []
              foldl routes init $ fn (acc route)
                fn-type $ Fn (List String) Route $ -> (List String)
                match
                  match-route-pattern (:pattern route) path
                  (:none) acc
                  (:some _)
                    let
                        verb $ method->string $ :method route
                      if (.includes? acc verb) acc $ .append acc verb
          :schema $ quote $ Fn (List Route) String
            -> $ List String
          :tags $ #{} :internal
        'cookie-session-middleware $ %{} 'CodeEntry
          :doc "|Middleware decrypting ChaCha20-Poly1305 session cookie (falling back to Bearer token if cookie absent) and populating :principal."
          :code $ quote $ defn cookie-session-middleware (key32 cookie-name)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              let
                  cookies $ parse-cookies $ :request ctx
                  candidate $ match (.get cookies cookie-name)
                    (:some cval) (Some cval)
                    (:none)
                      extract-bearer-token $ :request ctx
                match candidate
                  (:none)
                    error-response $ with-error-request-id (unauthorized "|missing session cookie") (:request-id ctx)
                  (:some tok)
                    match
                      open-session key32 cookie-name tok $ unix-time-ms
                      (:ok principal)
                        next $ struct-with ctx $ :principal (Some principal)
                      (:err msg)
                        error-response $ with-error-request-id (unauthorized msg) (:request-id ctx)
          :schema $ quote $ Fn Buffer String
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'cors-middleware $ %{} 'CodeEntry
          :doc "|Middleware handling CORS 204 OPTIONS preflight and attaching Access-Control-Allow-Origin, Vary: Origin, and credentials headers."
          :code $ quote $ defn cors-middleware (cfg)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              let
                  is-options? $ = (:method ctx) (HttpMethod :options)
                  opt-allow $ resolve-cors-origin cfg (:request ctx) is-options?
                if is-options?
                  match opt-allow
                    (:none) (next ctx)
                    (:some allow-origin)
                      let
                          base $ attach-cors-base-headers (no-content-response) cfg allow-origin
                          with-methods $ if
                            .empty? $ :allowed-methods cfg
                            , base $ with-header base |Access-Control-Allow-Methods
                              join-strings (:allowed-methods cfg) "|, "
                          with-hdrs $ if
                            .empty? $ :allowed-headers cfg
                            , with-methods $ with-header with-methods |Access-Control-Allow-Headers
                              join-strings (:allowed-headers cfg) "|, "
                        if
                          > (:max-age-seconds cfg) 0
                          with-header with-hdrs |Access-Control-Max-Age $ str $ floor (:max-age-seconds cfg)
                          , with-hdrs
                  let
                      resp $ next ctx
                    match opt-allow
                      (:none) resp
                      (:some allow-origin) (attach-cors-base-headers resp cfg allow-origin)
          :schema $ quote $ Fn CorsConfig
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'cron-secret-middleware $ %{} 'CodeEntry
          :doc "|Middleware verifying a shared cron/webhook secret header in constant time (returns 401 on missing or mismatch)."
          :code $ quote $ defn cron-secret-middleware (header-name expected-secret)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              match
                header (:request ctx) header-name
                (:none)
                  error-response $ with-error-request-id (unauthorized "|missing cron secret header") (:request-id ctx)
                (:some provided)
                  if (verify-shared-secret expected-secret provided) (next ctx)
                    error-response $ with-error-request-id (unauthorized "|invalid cron secret") (:request-id ctx)
          :schema $ quote $ Fn String String
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'decode-segments-loop $ %{} 'CodeEntry
          :doc "|RFC 3986 percent-decode a list of path segments."
          :code $ quote $ defn decode-segments-loop (segs idx total acc)
            if (>= idx total) (Some acc)
              let
                  raw $ .unwrap-or (.get segs idx) |
                match (url-decode raw)
                  (:ok decoded)
                    recur segs (+ idx 1) total $ .append acc decoded
                  (:err _) None
          :schema $ quote $ Fn (List String) Number Number (List String)
            -> $ Option $ List String
          :tags $ #{} :internal
        'default-cors-config $ %{} 'CodeEntry
          :doc "|Construct a standard CorsConfig for an explicit list of allowed origins (or ['*'])."
          :code $ quote $ defn default-cors-config (allowed-origins)
            CorsConfig :allowed-origins allowed-origins :allowed-methods ([] |GET |POST |PUT |PATCH |DELETE |OPTIONS) :allowed-headers ([] |Authorization |Content-Type |X-Request-Id) :exposed-headers ([] |X-Request-Id |ETag) :allow-credentials false :max-age-seconds 86400
          :schema $ quote $ Fn (List String) (-> CorsConfig)
        'emit-access-log! $ %{} 'CodeEntry
          :doc "|Emit a single-line structured JSON HTTP access log to stderr."
          :code $ quote $ defn emit-access-log! (request-id host method path status latency-ms)
            let
                clamped-ms $ if (< latency-ms 0) 0 latency-ms
                app-name $ host->app-name host
                lvl $ cond
                    >= status 500
                    , |error
                  (>= status 400) |warn
                  true |info
                log-doc $ JsonValue :object $ {}
                  |level $ JsonValue :string lvl
                  |layer $ JsonValue :string |backend
                  |msg $ JsonValue :string |http_access
                  |app $ JsonValue :string app-name
                  |host $ JsonValue :string host
                  |request_id $ JsonValue :string request-id
                  |method $ JsonValue :string $ method->string method
                  |path $ JsonValue :string path
                  |status $ JsonValue :number status
                  |latency_ms $ JsonValue :number clamped-ms
              eprintln $ .to-json log-doc
          :schema $ quote $ Fn String String HttpMethod String Number Number (-> Unit) (:features :io)
          :tags $ #{} :internal
        'extract-bearer-token $ %{} 'CodeEntry
          :doc "|Extract Bearer token from Authorization request header (case-insensitive scheme)."
          :code $ quote $ defn extract-bearer-token (req)
            match (header req |authorization)
              (:none) None
              (:some raw)
                let
                    trimmed $ .trim raw "| "
                  if
                    .starts-with? (ascii-lower trimmed) "|bearer "
                    let
                        tok $ .trim (.slice trimmed 7 None) "| "
                      if (.empty? tok) None $ Some tok
                    , None
          :schema $ quote $ Fn HttpRequest
            -> $ Option String
        'find-matching-route-loop $ %{} 'CodeEntry
          :doc "|Locate the first Route matching both HttpMethod and path pattern."
          :code $ quote $ defn find-matching-route-loop (routes idx total method path)
            if (>= idx total) None $ match (.get routes idx)
              (:none) None
              (:some route)
                if
                  = (:method route) method
                  match
                    match-route-pattern (:pattern route) path
                    (:some params)
                      Some $ RouteMatch :route route :params params
                    (:none)
                      recur routes (+ idx 1) total method path
                  recur routes (+ idx 1) total method path
          :schema $ quote $ Fn (List Route) Number Number HttpMethod String
            -> $ Option RouteMatch
          :tags $ #{} :internal
        'host->app-name $ %{} 'CodeEntry
          :doc "|Derive short app label from normalized hostname (e.g. timegrass.topix.im -> timegrass)."
          :code $ quote $ defn host->app-name (host)
            if (.empty? host) |unknown $ let
                first-label $ .unwrap-or
                  .get (.split host |.) 0
                  , |
              if (.empty? first-label) |unknown first-label
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
          :tests $ [] $ %{} 'TestEntry (:name |host-and-app-extraction)
            :code $ quote $ do
              assert= |timegrass $ calcit.web.router/host->app-name |timegrass.topix.im
              assert= |file-paste $ calcit.web.router/host->app-name |file-paste.topix.im
              assert= |s1 $ calcit.web.router/host->app-name |s1.tiye.me
              assert= |unknown $ calcit.web.router/host->app-name |
              let
                  req $ HttpRequest :method (HttpMethod :get) :path |/api/tasks :headers
                    [] $ calcit.web.http/make-header |Host |TimeGrass.Topix.IM:443
                    , :body $ HttpBody :empty
                assert= |timegrass.topix.im $ calcit.web.router/resolve-request-host req
        'join-strings $ %{} 'CodeEntry (:doc "|Join a List<String> using sep.")
          :code $ quote $ defn join-strings (xs sep)
            join-strings-loop xs sep 0 (.len xs) |
          :schema $ quote $ Fn (List String) String (-> String)
          :tags $ #{} :internal
        'join-strings-loop $ %{} 'CodeEntry
          :doc "|Internal loop joining List<String> with separator."
          :code $ quote $ defn join-strings-loop (xs sep idx total acc)
            if (>= idx total) acc $ let
                item $ .unwrap-or (.get xs idx) |
                next-acc $ if (= idx 0) item $ str acc sep item
              recur xs sep (+ idx 1) total next-acc
          :schema $ quote $ Fn (List String) String Number Number String (-> String)
          :tags $ #{} :internal
        'match-route-pattern $ %{} 'CodeEntry
          :doc "|Match a route pattern against a request path, returning captured route parameters on match."
          :code $ quote $ defn match-route-pattern (pattern path)
            match-segments-loop (split-path-segments pattern) (split-path-segments path) 0 $ {}
          :schema $ quote $ Fn String String
            -> $ Option $ Map String String
          :tests $ [] $ %{} 'TestEntry (:name |params-and-wildcards)
            :code $ quote $ do
              assert=
                Some $ {} $ |id "|task 42"
                calcit.web.router/match-route-pattern |/api/tasks/:id |/api/tasks/task%2042
              assert=
                Some $ {} $ |filepath |assets/css/app.css
                calcit.web.router/match-route-pattern |/static/*filepath |/static/assets/css/app.css
              assert= None $ calcit.web.router/match-route-pattern |/static/*filepath |/static
            :tags $ #{} :pure
        'match-segments-loop $ %{} 'CodeEntry
          :doc "|Match pattern segments against request path segments supporting exact, :param, and trailing *wildcard."
          :code $ quote $ defn match-segments-loop (pat-segs req-segs idx params)
            let
                plen $ .len pat-segs
                rlen $ .len req-segs
              if (>= idx plen)
                if (= idx rlen) (Some params) None
                let
                    pseg $ .unwrap-or (.get pat-segs idx) |
                  if (.starts-with? pseg |*)
                    if
                      and
                        = (+ idx 1) plen
                        < idx rlen
                      let
                          raw-name $ .strip-prefix pseg |*
                          wname $ if (.empty? raw-name) |wildcard raw-name
                          tail-segs $ .slice req-segs idx None
                        match
                          decode-segments-loop tail-segs 0 (.len tail-segs) ([])
                          (:some decoded-tail)
                            Some $ assoc params wname $ join-strings decoded-tail |/
                          (:none) None
                      , None
                    if (>= idx rlen) None $ let
                        rseg $ .unwrap-or (.get req-segs idx) |
                      if (.starts-with? pseg |:)
                        let
                            pname $ .strip-prefix pseg |:
                          if (.empty? pname) None $ match (url-decode rseg)
                            (:ok decoded)
                              recur pat-segs req-segs (+ idx 1) (assoc params pname decoded)
                            (:err _) None
                        if (= pseg rseg)
                          recur pat-segs req-segs (+ idx 1) params
                          , None
          :schema $ quote $ Fn (List String) (List String) Number (Map String String)
            -> $ Option $ Map String String
          :tags $ #{} :internal
        'method->string $ %{} 'CodeEntry
          :doc "|Format an HttpMethod as its canonical uppercase HTTP verb."
          :code $ quote $ defn method->string (m)
            match m
              (:get) |GET
              (:head) |HEAD
              (:post) |POST
              (:put) |PUT
              (:delete) |DELETE
              (:connect) |CONNECT
              (:options) |OPTIONS
              (:trace) |TRACE
              (:patch) |PATCH
              (:other s) s
          :schema $ quote $ Fn HttpMethod (-> String)
        'require-role-middleware $ %{} 'CodeEntry
          :doc "|Middleware requiring :principal to possess role (returns 401 when unauthenticated, 403 when missing role)."
          :code $ quote $ defn require-role-middleware (role)
            fn (ctx next)
              fn-type $ Fn WebContext
                Fn WebContext (-> HttpResponse) (:features :io)
                -> HttpResponse
                :features :io
              match (:principal ctx)
                (:none) (unauthorized-bearer-response ctx "|authentication required")
                (:some principal)
                  if
                    .includes? (:roles principal) role
                    next ctx
                    error-response $ with-error-request-id
                      forbidden $ str "|missing required role: " role
                      :request-id ctx
          :schema $ quote $ Fn String
            -> $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
        'resolve-cors-origin $ %{} 'CodeEntry
          :doc "|Resolve the Access-Control-Allow-Origin value when the incoming Origin is permitted."
          :code $ quote $ defn resolve-cors-origin (cfg req is-options?)
            let
                wildcard? $ .includes? (:allowed-origins cfg) |*
              match (header req |origin)
                (:some req-origin)
                  if (.empty? req-origin) None $ if wildcard?
                    if (:allow-credentials cfg) (Some req-origin) (Some |*)
                    if
                      .includes? (:allowed-origins cfg) req-origin
                      Some req-origin
                      , None
                (:none)
                  if
                    and is-options? wildcard? $ not $ :allow-credentials cfg
                    Some |*
                    , None
          :schema $ quote $ Fn CorsConfig HttpRequest Bool
            -> $ Option String
          :tags $ #{} :internal
        'resolve-request-host $ %{} 'CodeEntry
          :doc "|Extract normalized lowercase hostname (without port) from X-Forwarded-Host or Host header."
          :code $ quote $ defn resolve-request-host (req)
            let
                raw-opt $ match (header req |x-forwarded-host)
                  (:some v) (Some v)
                  (:none) (header req |host)
              match raw-opt
                (:none) |
                (:some raw)
                  let
                      first-comma $ .unwrap-or
                        .get (.split raw |,) 0
                        , |
                      trimmed $ .trim first-comma "| "
                      no-port $ .unwrap-or
                        .get (.split trimmed |:) 0
                        , |
                    ascii-lower no-port
          :schema $ quote $ Fn HttpRequest (-> String)
          :tags $ #{} :internal
        'resolve-request-id! $ %{} 'CodeEntry
          :doc "|Propagate a validated X-Request-Id header or generate 16 random bytes (32 hex chars)."
          :code $ quote $ defn resolve-request-id! (req)
            match (header req |x-request-id)
              (:some incoming)
                let
                    trimmed $ .trim incoming "| "
                  if (valid-request-id? trimmed) trimmed $ match (&secure-random-bytes Result 16 "|secure-random-bytes failed")
                    (:ok buf) (buffer->hex buf)
                    (:err _) |req-fallback-0000000000000000
              (:none)
                match (&secure-random-bytes Result 16 "|secure-random-bytes failed")
                  (:ok buf) (buffer->hex buf)
                  (:err _) |req-fallback-0000000000000000
          :schema $ quote $ Fn HttpRequest (-> String) (:features :io)
          :tags $ #{} :internal
        'result-handler $ %{} 'CodeEntry
          :doc "|Adapt a fallible WebContext -> Result<HttpResponse, ApiError> handler into a Route handler, rendering (:err api-err) via error-response with :request-id attached."
          :code $ quote $ defn result-handler (f)
            fn (ctx)
              fn-type $ Fn WebContext (-> HttpResponse) (:features :io)
              match (f ctx)
                (:ok resp) resp
                (:err api-err)
                  error-response $ with-error-request-id api-err $ :request-id ctx
          :schema $ quote $ Fn
            Fn WebContext
              -> $ Result HttpResponse calcit.web.http/ApiError
              :features :io
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
          :tests $ [] $ %{} 'TestEntry (:name |flat-let-q-pipeline-and-request-id)
            :code $ quote $ let
                handler $ calcit.web.router/result-handler $ fn (ctx)
                  fn-type $ Fn WebContext
                    -> $ Result HttpResponse calcit.web.http/ApiError
                    :features :io
                  let?
                      doc $ calcit.web.http/read-json-body (:request ctx) 4096
                      obj $ calcit.web.http/require-json-object doc
                      title $ calcit.web.http/json-req-str obj |title
                      limit $ calcit.web.http/json-opt-int obj |limit 20
                    Result :ok $ calcit.web.http/ok-json $ JsonValue :object
                      {}
                        |title $ JsonValue :string title
                        |limit $ JsonValue :number limit
                ok-req $ HttpRequest :method (HttpMethod :post) :path |/api/items :headers ([]) :body $ HttpBody :text "|{\"title\":\"ship\"}"
                ok-ctx $ calcit.web.router/WebContext :request ok-req :method (HttpMethod :post) :path |/api/items :raw-query | :query ({}) :params ({}) :request-id |req-ok :principal None
                ok-resp $ handler ok-ctx
                bad-req $ HttpRequest :method (HttpMethod :post) :path |/api/items :headers ([]) :body $ HttpBody :text "|{\"limit\":\"oops\"}"
                bad-ctx $ calcit.web.router/WebContext :request bad-req :method (HttpMethod :post) :path |/api/items :raw-query | :query ({}) :params ({}) :request-id |req-bad :principal None
                bad-resp $ handler bad-ctx
              assert= 200 $ :status ok-resp
              assert= 400 $ :status bad-resp
              assert= (Some |req-bad)
                .foldl (:headers bad-resp) None $ fn (acc h)
                  if
                    = (:name h) |X-Request-Id
                    Some $ :value h
                    , acc
            :tags $ #{} :pure
        'route-param $ %{} 'CodeEntry
          :doc "|Look up a captured ':param' or '*wildcard' path segment on WebContext."
          :code $ quote $ defn route-param (ctx name)
            .get (:params ctx) name
          :schema $ quote $ Fn WebContext String
            -> $ Option String
        'router-handler $ %{} 'CodeEntry
          :doc "|Build a WebContext handler dispatching List<Route> with automatic 405 Allow and 404 JSON error responses."
          :code $ quote $ defn router-handler (routes)
            fn (ctx)
              fn-type $ Fn WebContext (-> HttpResponse) (:features :io)
              match
                find-matching-route-loop routes 0 (.len routes) (:method ctx) (:path ctx)
                (:some matched)
                    :handler $ :route matched
                    struct-with ctx $ :params $ :params matched
                (:none)
                  let
                      allowed $ collect-allowed-methods routes $ :path ctx
                    if (.empty? allowed)
                      error-response $ with-error-request-id
                        not-found $ str "|route not found: " $ :path ctx
                        :request-id ctx
                      let
                          err $ with-error-request-id
                            method-not-allowed $ str "|method "
                              method->string $ :method ctx
                              , "| not allowed for " $ :path ctx
                            :request-id ctx
                        with-header (error-response err) |Allow $ join-strings allowed "|, "
          :schema $ quote $ Fn (List Route)
            -> $ Fn WebContext (-> HttpResponse) (:features :io)
        'safe-request-id-char? $ %{} 'CodeEntry
          :doc "|Check whether a character is safe in X-Request-Id ([A-Za-z0-9._:-])."
          :code $ quote $ defn safe-request-id-char? (ch)
            let
                c $ .get-char-code ch
              or
                and (>= c 48) (<= c 57)
                and (>= c 65) (<= c 90)
                and (>= c 97) (<= c 122)
                = c 45
                = c 95
                = c 46
                = c 58
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'safe-request-id-loop $ %{} 'CodeEntry
          :doc "|Validate all characters in an incoming X-Request-Id."
          :code $ quote $ defn safe-request-id-loop (s idx total)
            if (>= idx total) true $ let
                ch $ .unwrap-or (.get s idx) |
              if (safe-request-id-char? ch)
                recur s (+ idx 1) total
                , false
          :schema $ quote $ Fn String Number Number (-> Bool)
          :tags $ #{} :internal
        'security-headers-middleware $ %{} 'CodeEntry
          :doc "|Middleware attaching X-Content-Type-Options: nosniff and X-Frame-Options: DENY."
          :code $ quote $ defn security-headers-middleware (ctx next)
            let
                resp $ next ctx
                r1 $ with-header resp |X-Content-Type-Options |nosniff
              with-header r1 |X-Frame-Options |DENY
          :schema $ quote $ Fn WebContext
            Fn WebContext (-> HttpResponse) (:features :io)
            -> HttpResponse
            :features :io
        'serve-http $ %{} 'CodeEntry
          :doc "|Top-level WASI HTTP request adapter: parses path/query, manages X-Request-Id, executes middlewares + router, logs JSON access event, and returns HttpResponse."
          :code $ quote $ defn serve-http (middlewares routes req)
            let
                t0 $ monotonic-time-ms
                req-id $ resolve-request-id! req
                req-host $ resolve-request-host req
                raw-split $ split-raw-path $ :path req
                clean-path $ .unwrap-or (.get raw-split 0) |/
                raw-query $ .unwrap-or (.get raw-split 1) |
              match (parse-query raw-query)
                (:err msg)
                  let
                      err $ with-error-request-id
                        bad-request $ str "|invalid query string: " msg
                        , req-id
                      resp $ with-header (error-response err) |X-Request-Id req-id
                      dt $ - (monotonic-time-ms) t0
                    emit-access-log! req-id req-host (:method req) clean-path (:status resp) dt
                    Result :ok resp
                (:ok query-map)
                  let
                      ctx $ WebContext :request req :method (:method req) :path clean-path :raw-query raw-query :query query-map :params ({}) :request-id req-id :principal None
                      pipeline $ apply-middlewares middlewares $ router-handler routes
                      raw-resp $ pipeline ctx
                      final-resp $ with-header raw-resp |X-Request-Id req-id
                      dt $ - (monotonic-time-ms) t0
                    emit-access-log! req-id req-host (:method req) clean-path (:status final-resp) dt
                    Result :ok final-resp
          :schema $ quote $ Fn
            List $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
            List Route
            , HttpRequest
              -> $ Result HttpResponse String
              :features :io
        'split-path-segments $ %{} 'CodeEntry (:doc "|Split URL path into non-empty segments.")
          :code $ quote $ defn split-path-segments (path)
            .filter (.split path |/)
              fn (seg)
                not $ .empty? seg
          :schema $ quote $ Fn String
            -> $ List String
          :tags $ #{} :internal
        'unauthorized-bearer-response $ %{} 'CodeEntry
          :doc "|Build a 401 JSON error response with WWW-Authenticate: Bearer."
          :code $ quote $ defn unauthorized-bearer-response (ctx message)
            with-header
              error-response $ with-error-request-id (unauthorized message) (:request-id ctx)
              , |WWW-Authenticate |Bearer
          :schema $ quote $ Fn WebContext String (-> HttpResponse)
          :tags $ #{} :internal
        'valid-request-id? $ %{} 'CodeEntry
          :doc "|Check that an incoming X-Request-Id is 1..=128 safe ASCII token characters."
          :code $ quote $ defn valid-request-id? (s)
            let
                n $ .len s
              and (>= n 1) (<= n 128) (safe-request-id-loop s 0 n)
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'wrap-route $ %{} 'CodeEntry (:doc "|Wrap a single Route handler with a middleware.")
          :code $ quote $ defn wrap-route (mw route)
            struct-with route $ :handler $ apply-middlewares ([] mw) (:handler route)
          :schema $ quote $ Fn
            Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
            , Route (-> Route)
        'wrap-routes $ %{} 'CodeEntry
          :doc "|Wrap a group of Route handlers with a list of middlewares."
          :code $ quote $ defn wrap-routes (middlewares routes)
            .map routes $ fn (route)
              struct-with route $ :handler $ apply-middlewares middlewares (:handler route)
          :schema $ quote $ Fn
            List $ Fn WebContext
              Fn WebContext (-> HttpResponse) (:features :io)
              -> HttpResponse
              :features :io
            List Route
            -> $ List Route
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.router $ :require
          calcit.std.encoding :refer $ url-decode
          calcit.web.http :refer $ ascii-lower bad-request error-response forbidden header json-opt-str method-not-allowed no-content-response not-found parse-cookies parse-query read-json-body require-json-object split-raw-path unauthorized with-error-request-id with-header
          calcit.web.auth :refer $ AuthPrincipal buffer->hex open-session verify-jwt-hs256 verify-shared-secret
    'calcit.web.sse $ %{} 'FileEntry
      :defs $ {}
        'SseEvent $ %{} 'CodeEntry
          :doc "|Nominal Server-Sent Events (WHATWG SSE) frame with optional event name, event id, retry interval in milliseconds, and UTF-8 data payload."
          :code $ quote $ defstruct SseEvent
            :event $ Option String
            :id $ Option String
            :retry-ms $ Option UInt32
            :data String
          :schema $ quote StructDef
        'contains-crlf? $ %{} 'CodeEntry
          :doc "|Check whether a string contains CR or LF characters."
          :code $ quote $ defn contains-crlf? (s)
            or (.includes? s "|") (.includes? s "|\n")
          :schema $ quote $ Fn String (-> Bool)
          :tags $ #{} :internal
        'format-data-lines-loop $ %{} 'CodeEntry
          :doc "|Tail-recursively prefix every LF-normalized line of SSE data with 'data: ' and trailing LF."
          :code $ quote $ defn format-data-lines-loop (remaining acc)
            match (.split-once remaining "|\n")
              (:none) (str acc "|data: " remaining "|\n")
              (:some pair)
                let
                    head $ .unwrap-or (.get pair 0) |
                    tail $ .unwrap-or (.get pair 1) |
                  recur tail $ str acc "|data: " head "|\n"
          :schema $ quote $ Fn String String (-> String)
          :tags $ #{} :internal
        'format-sse-comment $ %{} 'CodeEntry
          :doc "|Format a WHATWG SSE comment/keepalive frame (': <text>\\n\\n') with CR/LF stripped to prevent frame injection."
          :code $ quote $ defn format-sse-comment (comment)
            let
                cleaned $ .replace (.replace comment "|" |) "|\n" |
              str "|: " cleaned "|\n\n"
          :schema $ quote $ Fn String (-> String)
          :tests $ [] $ %{} 'TestEntry (:name |comment-keepalive-sanitization)
            :code $ quote $ do
              assert= "|: keepalive\n\n" $ calcit.web.sse/format-sse-comment |keepalive
              assert= "|: \n\n" $ calcit.web.sse/format-sse-comment |
              assert= "|: pingdata: injected\n\n" $ calcit.web.sse/format-sse-comment "|ping\ndata: injected"
            :tags $ #{} :pure
        'format-sse-frame $ %{} 'CodeEntry
          :doc "|Format an SseEvent into a WHATWG Server-Sent Events wire frame ending in '\\n\\n', rejecting CR/LF injection in :event or :id and splitting multi-line :data across 'data: ' lines."
          :code $ quote $ defn format-sse-frame (event)
            let
                event-res $ match (:event event)
                  (:none) (Result :ok |)
                  (:some ev)
                    if (contains-crlf? ev) (Result :err "|SSE :event must not contain CR or LF")
                      Result :ok $ str "|event: " ev "|\n"
              match event-res
                (:err err) (Result :err err)
                (:ok prefix1)
                  let
                      id-res $ match (:id event)
                        (:none) (Result :ok prefix1)
                        (:some id-val)
                          if (contains-crlf? id-val) (Result :err "|SSE :id must not contain CR or LF")
                            Result :ok $ str prefix1 "|id: " id-val "|\n"
                    match id-res
                      (:err err) (Result :err err)
                      (:ok prefix2)
                        let
                            prefix3 $ match (:retry-ms event)
                              (:none) prefix2
                              (:some ms)
                                str prefix2 "|retry: " (.to-string ms) "|\n"
                            normalized $ .replace
                              .replace (:data event) "|\n" "|\n"
                              , "|" "|\n"
                            body $ format-data-lines-loop normalized prefix3
                          Result :ok $ str body "|\n"
          :schema $ quote $ Fn SseEvent
            -> $ Result String String
          :tests $ [] $ %{} 'TestEntry (:name |whatwg-framing-multiline-and-crlf-guard)
            :code $ quote $ do
              assert= (Result :ok "|data: hello world\n\n")
                calcit.web.sse/format-sse-frame $ calcit.web.sse/sse-data "|hello world"
              assert= (Result :ok "|data: \n\n")
                calcit.web.sse/format-sse-frame $ calcit.web.sse/sse-data |
              assert=
                Result :ok "|event: patch\ndata: {\"op\":\"add\"}\ndata: {\"op\":\"commit\"}\n\n"
                calcit.web.sse/format-sse-frame $ calcit.web.sse/sse-named |patch "|{\"op\":\"add\"}\n{\"op\":\"commit\"}"
              assert=
                Result :ok "|event: sync\nid: evt-42\nretry: 2500\ndata: a\ndata: b\ndata: c\n\n"
                calcit.web.sse/format-sse-frame $ calcit.web.sse/sse-event (Some |sync) (Some |evt-42)
                  Some $ assert-type 2500 UInt32
                  , "|a\nbc"
              assert= true $ .err? $ calcit.web.sse/format-sse-frame (calcit.web.sse/sse-named "|bad\nevent" |x)
              assert= true $ .err? $ calcit.web.sse/format-sse-frame (calcit.web.sse/sse-named "|badevent" |x)
              assert= true $ .err? $ calcit.web.sse/format-sse-frame
                calcit.web.sse/sse-event None (Some "|id-1\ndata: injected") None |x
            :tags $ #{} :pure
        'sse-data $ %{} 'CodeEntry
          :doc "|Construct an unnamed SseEvent carrying only UTF-8 data."
          :code $ quote $ defn sse-data (data)
            SseEvent :event None :id None :retry-ms None :data data
          :schema $ quote $ Fn String (-> SseEvent)
        'sse-event $ %{} 'CodeEntry
          :doc "|Construct a full SseEvent with optional event type, optional id, optional retry-ms, and UTF-8 data."
          :code $ quote $ defn sse-event (event-opt id-opt retry-ms-opt data)
            SseEvent :event event-opt :id id-opt :retry-ms retry-ms-opt :data data
          :schema $ quote $ Fn (Option String) (Option String) (Option UInt32) String (-> SseEvent)
        'sse-headers $ %{} 'CodeEntry
          :doc "|Build standard WASI HTTP 0.2 compliant SSE response headers (Content-Type, Cache-Control, X-Accel-Buffering, without forbidden hop-by-hop Connection headers) plus caller extra headers."
          :code $ quote $ defn sse-headers (extra-headers)
            .concat
              [] (make-header |Content-Type "|text/event-stream; charset=utf-8") (make-header |Cache-Control "|no-cache, no-transform") (make-header |X-Accel-Buffering |no)
              , extra-headers
          :schema $ quote $ Fn (List HttpHeader)
            -> $ List HttpHeader
          :tests $ [] $ %{} 'TestEntry (:name |wasi-safe-sse-headers)
            :code $ quote $ let
                hdrs $ calcit.web.sse/sse-headers $ [] (calcit.web.http/make-header |X-Stream-Topic |orders)
              assert= 4 $ .len hdrs
              assert=
                Some $ HttpHeader :name |Content-Type :value "|text/event-stream; charset=utf-8"
                .get hdrs 0
              assert=
                Some $ HttpHeader :name |Cache-Control :value "|no-cache, no-transform"
                .get hdrs 1
              assert=
                Some $ HttpHeader :name |X-Accel-Buffering :value |no
                .get hdrs 2
              assert=
                Some $ HttpHeader :name |X-Stream-Topic :value |orders
                .get hdrs 3
            :tags $ #{} :pure
        'sse-named $ %{} 'CodeEntry
          :doc "|Construct a named SseEvent with an explicit event type and UTF-8 data."
          :code $ quote $ defn sse-named (event-name data)
            SseEvent :event (Some event-name) :id None :retry-ms None :data data
          :schema $ quote $ Fn String String (-> SseEvent)
        'sse-stream-response! $ %{} 'CodeEntry
          :doc "|Start a 200 OK text/event-stream streaming HTTP response with standard WASI-safe SSE headers, invoking callback with an active HttpStreamWriter."
          :code $ quote $ defn sse-stream-response! (extra-headers callback)
            http-stream-response! 200 (sse-headers extra-headers) callback
          :schema $ quote $ Fn (List HttpHeader)
            Fn HttpStreamWriter
              -> $ Result Unit String
              :features :pass
            -> $ Result HttpResponse String
          :tests $ [] $ %{} 'TestEntry (:name |stream-accumulation-and-error-propagation)
            :code $ quote $ do
              let
                  res $ calcit.web.sse/sse-stream-response!
                    [] $ calcit.web.http/make-header |X-Request-Id |req-sse-1
                    fn (writer)
                      match (calcit.web.sse/sse-write-comment! writer |keepalive)
                        (:err err) (Result :err err)
                        (:ok _)
                          match
                            calcit.web.sse/sse-write-event! writer $ calcit.web.sse/sse-event (Some |ready) (Some |1)
                              Some $ assert-type 1000 UInt32
                              , "|{\"ok\":true}"
                            (:err err) (Result :err err)
                            (:ok _)
                              calcit.web.sse/sse-write-event! writer $ calcit.web.sse/sse-named |chunk "|line-1\nline-2"
                match res
                  (:err err) (raise err)
                  (:ok resp)
                    do
                      assert= 200 $ :status resp
                      assert= 4 $ .len $ :headers resp
                      assert=
                        HttpBody :text "|: keepalive\n\nevent: ready\nid: 1\nretry: 1000\ndata: {\"ok\":true}\n\nevent: chunk\ndata: line-1\ndata: line-2\n\n"
                        :body resp
              let
                  bad-res $ calcit.web.sse/sse-stream-response! ([])
                    fn (writer)
                      calcit.web.sse/sse-write-event! writer $ calcit.web.sse/sse-named "|bad\nname" |payload
                assert= true $ .err? bad-res
            :tags $ #{} :pure
        'sse-write-comment! $ %{} 'CodeEntry
          :doc "|Write and flush a sanitized SSE comment/keepalive frame to an active HttpStreamWriter."
          :code $ quote $ defn sse-write-comment! (writer comment)
            http-stream-write! writer $ format-sse-comment comment
          :schema $ quote $ Fn HttpStreamWriter String
            -> $ Result Unit String
        'sse-write-event! $ %{} 'CodeEntry
          :doc "|Format and flush an SseEvent frame to an active HttpStreamWriter, returning Result :err if :event or :id contains CR/LF."
          :code $ quote $ defn sse-write-event! (writer event)
            match (format-sse-frame event)
              (:err err) (Result :err err)
              (:ok frame) (http-stream-write! writer frame)
          :schema $ quote $ Fn HttpStreamWriter SseEvent
            -> $ Result Unit String
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.sse $ :require
          calcit.web.http :refer $ make-header
    'calcit.web.test $ %{} 'FileEntry
      :defs $ {}
        'build-demo-multipart-body $ %{} 'CodeEntry
          :doc "|Build a binary multipart/form-data wire Buffer combining a UTF-8 title field and raw binary PNG payload."
          :code $ quote $ defn build-demo-multipart-body (boundary title png-buf)
            let
                p1 $ .to-utf8-bytes $ str |-- boundary "|\nContent-Disposition: form-data; name=\"title\"\n\n" title "|\n--" boundary "|\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.png\"\nContent-Type: image/png\n\n"
                p3 $ .to-utf8-bytes $ str "|\n--" boundary "|--\n"
                full-hex $ str (buffer->hex p1) (buffer->hex png-buf) (buffer->hex p3)
              match
                try-parse-cirru-edn-as (str "|buf " full-hex) Buffer
                (:ok b) b
                (:err e) (raise e)
          :schema $ quote $ Fn String String Buffer (-> Buffer)
          :tags $ #{} :internal
        'main! $ %{} 'CodeEntry
          :doc "|Run the complete calcit.web regression suite across Native and WASI 0.3 command targets."
          :code $ quote $ defn main! () (run-http-tests!) (run-handler-and-json-tests!) (run-multipart-tests!) (run-sse-tests!) (run-upstream-tests!) (run-auth-tests!) (run-router-and-demo-tests!) (println |calcit-web-all-tests-passed!)
          :schema $ quote $ Fn (-> Unit) (:features :io)
        'reload! $ %{} 'CodeEntry (:doc "|No-op reload hook for test runner.")
          :code $ quote $ defn reload! () &unit
          :schema $ quote $ Fn (-> Unit)
        'resp-body-string $ %{} 'CodeEntry (:doc "|Extract UTF-8 body string from HttpResponse.")
          :code $ quote $ defn resp-body-string (resp)
            match (:body resp)
              (:empty) |
              (:text s) s
              (:bytes b)
                .unwrap-or (.to-utf8 b) |
          :schema $ quote $ Fn HttpResponse (-> String)
          :tags $ #{} :internal
        'resp-header $ %{} 'CodeEntry
          :doc "|Helper reading a header case-insensitively from HttpResponse."
          :code $ quote $ defn resp-header (resp name)
            let
                dummy-req $ HttpRequest :method (HttpMethod :get) :path |/ :headers (:headers resp) :body $ HttpBody :empty
              header dummy-req name
          :schema $ quote $ Fn HttpResponse String
            -> $ Option String
          :tags $ #{} :internal
        'run-auth-tests! $ %{} 'CodeEntry
          :doc "|Verify Argon2id, JWT HS256 & EdDSA, ChaCha20-Poly1305 encrypted cookies with AAD, and constant-time shared secrets."
          :code $ quote $ defn run-auth-tests! ()
            let
                raw $ &buffer 0 1 2 250 251 252 253 254 255
                hex $ buffer->hex raw
                b64 $ buffer->base64url raw
              assert= (Result :ok raw) (hex->buffer hex)
              assert= (Result :ok raw) (base64url->buffer b64)
              assert= true $ .err? $ hex->buffer |zz
              assert= true $ .err? $ base64url->buffer |+/8=
            let
                salt16 $ .to-utf8-bytes |0123456789abcdef
              match (hash-password-with-salt "|s3cr3t-密码!" salt16)
                (:err e) (raise e)
                (:ok phc)
                  do
                    assert= true $ .starts-with? phc |$argon2id$v=19$
                    assert= (Result :ok true) (verify-password "|s3cr3t-密码!" phc)
                    assert= (Result :ok false) (verify-password |wrong-password phc)
              match (hash-password |random-salted-pw)
                (:err e) (raise e)
                (:ok phc2)
                  assert= (Result :ok true) (verify-password |random-salted-pw phc2)
              assert= true $ .err? $ hash-password-with-salt |pw (.to-utf8-bytes |short)
              assert= true $ .err? $ verify-password |pw |not-a-valid-phc
            let
                p $ AuthPrincipal :subject |user-101 :roles ([] |member |editor) :issued-at-ms 1700000000000 :expires-at-ms 1700003600000 :session-id |sess-abc
                hs-key $ .to-utf8-bytes |hs256-super-secret-key-32-bytes!
                wrong-hs-key $ .to-utf8-bytes |hs256-wrong-secret-key-32-bytes!
              match (sign-jwt-hs256 hs-key p)
                (:err e) (raise e)
                (:ok jwt)
                  do
                    assert= (Result :ok p) (verify-jwt-hs256 hs-key jwt 1700001000000)
                    assert= true $ .err? $ verify-jwt-hs256 hs-key jwt 1700003600000
                    assert= true $ .err? $ verify-jwt-hs256 wrong-hs-key jwt 1700001000000
                    assert= true $ .err? $ verify-jwt-hs256 hs-key (str jwt |x) 1700001000000
              let
                  ed-seed $ &buffer 157 97 177 157 239 253 90 96 186 132 74 244 146 236 44 196 68 73 197 105 123 50 105 25 112 59 172 3 28 174 127 96
                  other-seed $ &buffer 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32
                match (derive-ed25519-public-key ed-seed)
                  (:err e) (raise e)
                  (:ok pubkey)
                    match (derive-ed25519-public-key other-seed)
                      (:err e) (raise e)
                      (:ok wrong-pubkey)
                        match (sign-jwt-eddsa ed-seed p)
                          (:err e) (raise e)
                          (:ok ed-jwt)
                            do
                              assert= (Result :ok p) (verify-jwt-eddsa pubkey ed-jwt 1700001000000)
                              assert= true $ .err? $ verify-jwt-eddsa pubkey ed-jwt 1700003600001
                              assert= true $ .err? $ verify-jwt-eddsa wrong-pubkey ed-jwt 1700001000000
                              assert= true $ .err? $ verify-jwt-hs256 hs-key ed-jwt 1700001000000
              let
                  aead-key $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                  wrong-aead-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                  nonce12 $ .to-utf8-bytes |nonce-12byte
                match (seal-session-with-nonce aead-key nonce12 |cw_sid p)
                  (:err e) (raise e)
                  (:ok tok)
                    do
                      assert= (Result :ok p) (open-session aead-key |cw_sid tok 1700001000000)
                      assert= true $ .err? $ open-session aead-key |other_cookie_aad tok 1700001000000
                      assert= true $ .err? $ open-session wrong-aead-key |cw_sid tok 1700001000000
                      assert= true $ .err? $ open-session aead-key |cw_sid tok 1700003600000
                      assert= true $ .err? $ open-session aead-key |cw_sid (str tok |A) 1700001000000
                match (seal-session aead-key |cw_sid p)
                  (:err e) (raise e)
                  (:ok rnd-tok)
                    assert= (Result :ok p) (open-session aead-key |cw_sid rnd-tok 1700001000000)
            let
                qr-key $ .to-utf8-bytes |0123456789abcdef0123456789abcdef
                wrong-qr-key $ .to-utf8-bytes |fedcba9876543210fedcba9876543210
                qr-principal $ AuthPrincipal :subject |qr-user :roles ([] |user) :issued-at-ms 1700000000000 :expires-at-ms 1700003600000 :session-id |qr-sid
              match (calcit.web.auth/issue-qr-login-token qr-key |qr-user 1700000000000 120000)
                (:err e) (raise e)
                (:ok qr-tok)
                  do
                    assert= (Result :ok |qr-user) (calcit.web.auth/verify-qr-login-token qr-key qr-tok 1700000060000)
                    assert= (Result :ok |qr-user) (calcit.web.auth/verify-qr-login-token qr-key qr-tok 1700000120000)
                    assert= true $ .err? $ calcit.web.auth/verify-qr-login-token qr-key qr-tok 1700000120001
                    assert= true $ .err? $ calcit.web.auth/verify-qr-login-token wrong-qr-key qr-tok 1700000060000
                    assert= true $ .err? $ calcit.web.auth/verify-qr-login-token qr-key (str qr-tok |A) 1700000060000
              match (seal-session qr-key |cw_session qr-principal)
                (:err e) (raise e)
                (:ok sess-tok)
                  assert= true $ .err? $ calcit.web.auth/verify-qr-login-token qr-key sess-tok 1700000060000
              match (seal-session qr-key |calcit.web.qr_login qr-principal)
                (:err e) (raise e)
                (:ok wrong-purpose-tok)
                  assert= true $ .err? $ calcit.web.auth/verify-qr-login-token qr-key wrong-purpose-tok 1700000060000
            assert= true $ verify-shared-secret |cron-key-2026 |cron-key-2026
            assert= false $ verify-shared-secret |cron-key-2026 |cron-key-2027
            assert= false $ verify-shared-secret | |
            assert= false $ verify-shared-secret | |non-empty
            assert= false $ verify-shared-secret |non-empty |
          :schema $ quote $ Fn (-> Unit) (:features :io)
        'run-handler-and-json-tests! $ %{} 'CodeEntry
          :doc "|Verify result-handler, authed-handler, typed JSON extractors, and Result/Option-to-ApiError mappers across Native and WASI."
          :code $ quote $ defn run-handler-and-json-tests! ()
            let
                raw-obj $ {}
                  |name $ JsonValue :string |Ada
                  |count $ JsonValue :number 7
                  |ratio $ JsonValue :number 2.5
                  |active $ JsonValue :bool true
                  |tags $ JsonValue :array $ [] (JsonValue :string |wasi)
                  |empty $ JsonValue :null
              assert= (Result :ok raw-obj)
                calcit.web.http/require-json-object $ JsonValue :object raw-obj
              assert= true $ .err? $ calcit.web.http/require-json-object (JsonValue :null)
              assert= (Result :ok |Ada) (calcit.web.http/json-req-str raw-obj |name)
              assert= (Result :ok |def) (calcit.web.http/json-opt-str raw-obj |empty |def)
              assert= true $ .err? $ calcit.web.http/json-opt-str raw-obj |count |def
              assert= (Result :ok 7) (calcit.web.http/json-req-int raw-obj |count)
              assert= true $ .err? $ calcit.web.http/json-req-int raw-obj |ratio
              assert= (Result :ok 10) (calcit.web.http/json-opt-int raw-obj |empty 10)
              assert= (Result :ok true) (calcit.web.http/json-req-bool raw-obj |active)
              assert= (Result :ok false) (calcit.web.http/json-opt-bool raw-obj |empty false)
              assert=
                Result :ok $ [] $ JsonValue :string |wasi
                calcit.web.http/json-req-array raw-obj |tags
              assert=
                Result :ok $ []
                calcit.web.http/json-opt-array raw-obj |empty
              let
                  ok-r $ assert-type (Result :ok 42) (Result Number String)
                  err-r $ assert-type (Result :err |bad) (Result Number String)
                  none-s $ assert-type None $ Option String
                assert= (Result :ok 42) (calcit.web.http/map-err->api-error ok-r internal-error)
                assert= true $ .err? $ calcit.web.http/map-err->api-error err-r internal-error
                assert= (Result :ok |x)
                  calcit.web.http/option-or-err (Some |x) (bad-request |nope)
                assert= true $ .err? $ calcit.web.http/option-or-err none-s (bad-request |nope)
                assert= (Result :ok 42) (calcit.web.http/or-bad-request ok-r)
                assert= true $ .err? $ calcit.web.http/or-bad-request err-r
                assert= (Result :ok 42) (calcit.web.http/or-internal-error ok-r)
                assert= true $ .err? $ calcit.web.http/or-internal-error err-r
                assert= (Result :ok |x)
                  calcit.web.http/or-not-found (Some |x) |missing
                assert= true $ .err? $ calcit.web.http/or-not-found none-s |missing
              let
                  rh $ calcit.web.router/result-handler $ fn (ctx)
                    fn-type $ Fn WebContext
                      -> $ Result HttpResponse ApiError
                      :features :io
                    let?
                        doc $ read-json-body (:request ctx) 4096
                        obj $ calcit.web.http/require-json-object doc
                        title $ calcit.web.http/json-req-str obj |title
                      Result :ok $ ok-json $ JsonValue :object
                        {} $ |title $ JsonValue :string title
                  ah $ calcit.web.router/authed-handler $ fn (ctx p)
                    fn-type $ Fn WebContext AuthPrincipal
                      -> $ Result HttpResponse ApiError
                      :features :io
                    let?
                        id $ calcit.web.http/or-not-found (route-param ctx |id) "|missing id"
                      Result :ok $ ok-json $ JsonValue :object
                        {}
                          |sub $ JsonValue :string $ :subject p
                          |id $ JsonValue :string id
                  req-ok $ HttpRequest :method (HttpMethod :post) :path |/items :headers ([]) :body $ HttpBody :text "|{\"title\":\"ok\"}"
                  req-bad $ HttpRequest :method (HttpMethod :post) :path |/items :headers ([]) :body $ HttpBody :text |{}
                  ctx-ok $ WebContext :request req-ok :method (HttpMethod :post) :path |/items :raw-query | :query ({}) :params
                    {} $ |id |9
                    , :request-id |wasi-r1 :principal None
                  ctx-bad $ WebContext :request req-bad :method (HttpMethod :post) :path |/items :raw-query | :query ({}) :params ({}) :request-id |wasi-r2 :principal None
                  p $ AuthPrincipal :subject |u1 :roles ([] |user) :issued-at-ms 1 :expires-at-ms 2 :session-id |s1
                  ctx-auth $ struct-with ctx-ok $ :principal (Some p)
                  r1 $ rh ctx-ok
                  r2 $ rh ctx-bad
                  a1 $ ah ctx-ok
                  a2 $ ah ctx-auth
                assert= 200 $ :status r1
                assert= 400 $ :status r2
                assert= (Some |wasi-r2) (resp-header r2 |X-Request-Id)
                assert= 401 $ :status a1
                assert= (Some |wasi-r1) (resp-header a1 |X-Request-Id)
                assert= 200 $ :status a2
                println |handler-and-json-tests-ok
          :schema $ quote $ Fn (-> Unit) (:features :io)
        'run-http-tests! $ %{} 'CodeEntry
          :doc "|Verify calcit.web.http headers, percent-UTF-8 query, pagination, cookies, ETags, errors, and bounded JSON/form body readers."
          :code $ quote $ defn run-http-tests! ()
            let
                req $ HttpRequest :method (HttpMethod :post) :path |/api/search?q=%E4%BD%A0%E5%A5%BD+Calcit&tag=wasi&tag=web&page=2&limit=999#top :headers
                  [] (make-header |X-Custom "|alpha\nbeta") (make-header |x-custom |second) (make-header |Cookie "|a=1; b=\"two\"") (make-header |cookie "|a=ignored; c=3") (make-header |If-None-Match "|\"old\", W/\"rev-42\"")
                  , :body $ HttpBody :text "|{\"hello\":\"世界\"}"
              assert= (Some |alphabeta) (header req |X-CUSTOM)
              assert= ([] |alphabeta |second) (headers-named req |x-custom)
              let
                  sp $ split-raw-path $ :path req
                assert= |/api/search $ .unwrap-or (.get sp 0) |
                assert= |q=%E4%BD%A0%E5%A5%BD+Calcit&tag=wasi&tag=web&page=2&limit=999 $ .unwrap-or (.get sp 1) |
                match
                  parse-query $ .unwrap-or (.get sp 1) |
                  (:err e) (raise e)
                  (:ok q)
                    do
                      assert= (Some "|你好 Calcit") (query-first q |q)
                      assert=
                        Some $ [] |wasi |web
                        .get q |tag
                      assert=
                        Result :ok $ Some 2
                        query-int q |page
                      assert= (Result :ok None) (query-int q |missing)
                      assert=
                        Result :ok $ PageParams :page 2 :limit 50 :offset 50
                        parse-page-params q 20 50
              match (parse-query |page=0)
                (:err e) (raise e)
                (:ok q0)
                  assert= true $ .err? $ parse-page-params q0 20 50
              match (parse-query |page=abc)
                (:err e) (raise e)
                (:ok qbad)
                  do
                    assert= true $ .err? $ query-int qbad |page
                    assert= true $ .err? $ parse-page-params qbad 20 50
              assert= true $ .err? $ percent-decode-utf8 |%E4%BD
              assert= true $ .err? $ percent-decode-utf8 |%ZZ
              let
                  cookies $ parse-cookies req
                assert= (Some |1) (.get cookies |a)
                assert= (Some |two) (.get cookies |b)
                assert= (Some |3) (.get cookies |c)
              let
                  spec $ CookieSpec :path |/app :max-age (Some 3600) :http-only true :secure false :same-site $ SameSite :strict
                  c1 $ set-cookie-header |sid |v1 spec
                  c2 $ clear-cookie-header |old spec
                  resp0 $ with-headers
                    ok-json $ JsonValue :bool true
                    [] c1 c2 (make-header |X-Trace |t1) (make-header |x-trace |t2)
                  dummy-req $ HttpRequest :method (HttpMethod :get) :path |/ :headers (:headers resp0) :body $ HttpBody :empty
                assert= 2 $ .len $ headers-named dummy-req |set-cookie
                assert= ([] |t2) (headers-named dummy-req |x-trace)
              assert= true $ etag-matches? req |rev-42
              assert= false $ etag-matches? req |rev-99
              let
                  r304 $ not-modified-response |rev-42
                  r204 $ no-content-response
                  r201 $ created-json $ JsonValue :object
                    {} $ |id $ JsonValue :number 7
                  rtxt $ text-response (assert-type 200 UInt16) |pong
                  rhtm $ html-response (assert-type 200 UInt16) |<h1>Hi</h1>
                assert= 304 $ :status r304
                assert= (Some "|\"rev-42\"") (resp-header r304 |etag)
                assert= 204 $ :status r204
                assert= 201 $ :status r201
                assert= (Some "|text/plain; charset=utf-8") (resp-header rtxt |content-type)
                assert= (Some "|text/html; charset=utf-8") (resp-header rhtm |content-type)
              assert= 400 $ :status $ bad-request |x
              assert= 401 $ :status $ unauthorized |x
              assert= 403 $ :status $ forbidden |x
              assert= 404 $ :status $ not-found |x
              assert= 405 $ :status $ method-not-allowed |x
              assert= 413 $ :status $ payload-too-large |x
              assert= 415 $ :status $ unsupported-media-type |x
              assert= 422 $ :status $ unprocessable |x
              assert= 500 $ :status $ internal-error |x
              assert= 502 $ :status $ bad-gateway |x
              assert= 504 $ :status $ gateway-timeout |x
              match (read-json-body req 64)
                (:err _)
                  raise "|expected read-json-body to succeed within 64 bytes"
                (:ok jv)
                  assert= "|{\"hello\":\"世界\"}" $ .to-json jv
              match (read-body-text req 8)
                (:ok _)
                  raise "|expected read-body-text to enforce max-bytes -> 413"
                (:err api-err)
                  assert= 413 $ :status api-err
              let
                  bad-json-req $ HttpRequest :method (HttpMethod :post) :path |/ :headers ([]) :body $ HttpBody :text |{broken
                  bad-utf8-req $ HttpRequest :method (HttpMethod :post) :path |/ :headers ([]) :body $ HttpBody :bytes (&buffer 255 254)
                match (read-json-body bad-json-req 64)
                  (:ok _) (raise "|expected malformed JSON to fail with 400")
                  (:err api-err)
                    assert= 400 $ :status api-err
                match (read-body-text bad-utf8-req 64)
                  (:ok _) (raise "|expected invalid UTF-8 bytes to fail with 400")
                  (:err api-err)
                    assert= 400 $ :status api-err
              let
                  form-req $ HttpRequest :method (HttpMethod :post) :path |/submit :headers
                    [] $ make-header |Content-Type "|Application/X-WWW-Form-Urlencoded; charset=UTF-8"
                    , :body $ HttpBody :text |title=%E4%BD%A0%E5%A5%BD+WASI&role=user&role=admin
                  no-ct-req $ HttpRequest :method (HttpMethod :post) :path |/submit :headers ([]) :body $ HttpBody :text |a=1
                  json-ct-req $ HttpRequest :method (HttpMethod :post) :path |/submit :headers
                    [] $ make-header |Content-Type |application/json
                    , :body $ HttpBody :text "|{\"a\":1}"
                match (read-form-body form-req 256)
                  (:err _) (raise "|expected read-form-body to decode UTF-8 form")
                  (:ok form)
                    do
                      assert= (Some "|你好 WASI") (query-first form |title)
                      assert=
                        Some $ [] |user |admin
                        .get form |role
                match (read-form-body form-req 10)
                  (:ok _)
                    raise "|expected read-form-body to reject oversized form with 413"
                  (:err api-err)
                    assert= 413 $ :status api-err
                match (read-form-body no-ct-req 256)
                  (:ok _) (raise "|expected missing Content-Type to fail with 415")
                  (:err api-err)
                    assert= 415 $ :status api-err
                match (read-form-body json-ct-req 256)
                  (:ok _) (raise "|expected wrong Content-Type to fail with 415")
                  (:err api-err)
                    assert= 415 $ :status api-err
          :schema $ quote $ Fn (-> Unit)
        'run-multipart-tests! $ %{} 'CodeEntry
          :doc "|Verify RFC 7578 binary-safe multipart parser, mime-type-for-path, respond-with-etag, rate-limit window helpers, and demo POST /api/upload endpoint."
          :code $ quote $ defn run-multipart-tests! ()
            let
                png-bytes $ &buffer 0x89 0x50 0x4e 0x47 0x00 0xff
                wire-buf $ build-demo-multipart-body |wasi-bound-01 "|你好 WASI" png-bytes
                req-ok $ HttpRequest :method (HttpMethod :post) :path |/api/upload :headers
                  [] $ make-header |Content-Type "|Multipart/Form-Data; boundary=\"wasi-bound-01\""
                  , :body $ HttpBody :bytes wire-buf
                req-415 $ HttpRequest :method (HttpMethod :post) :path |/api/upload :headers
                  [] $ make-header |Content-Type |application/json
                  , :body $ HttpBody :text |{}
                req-unclosed $ HttpRequest :method (HttpMethod :post) :path |/api/upload :headers
                  [] $ make-header |Content-Type "|multipart/form-data; boundary=ub"
                  , :body $ HttpBody :text "|--ub\nContent-Disposition: form-data; name=\"a\"\n\nhi"
              assert= (Result :ok |wasi-bound-01) (extract-multipart-boundary "|Multipart/Form-Data; boundary=\"wasi-bound-01\"")
              assert= |image/png $ mime-type-for-path |sample.png
              assert= |application/wasm $ mime-type-for-path |/pkg/app.wasm
              let
                  etag-miss $ respond-with-etag
                    HttpRequest :method (HttpMethod :get) :path |/a.js :headers ([]) :body $ HttpBody :empty
                    , |v1 "|text/javascript; charset=utf-8" (HttpBody :text |1;) ([])
                  etag-hit $ respond-with-etag
                    HttpRequest :method (HttpMethod :get) :path |/a.js :headers
                      [] $ make-header |If-None-Match "|\"v1\""
                      , :body $ HttpBody :empty
                    , |v1 "|text/javascript; charset=utf-8" (HttpBody :text |1;) ([])
                  rl-1 $ check-rate-limit-window None 1000 5000 $ assert-type 1 UInt32
                  rl-2 $ check-rate-limit-window
                    Some $ :next-window rl-1
                    , 1200 5000 $ assert-type 1 UInt32
                assert= 200 $ :status etag-miss
                assert= 304 $ :status etag-hit
                assert= true $ :allowed rl-1
                assert= false $ :allowed rl-2
                assert= 4 $ .len $ rate-limit-headers rl-2
                assert= 429 $ :status $ too-many-requests "|slow down"
              match
                read-multipart-body req-ok 4096 $ assert-type 8 UInt32
                (:err _)
                  raise "|expected multipart request to parse in WASI/Native test"
                (:ok parts)
                  do
                    assert= 2 $ .len parts
                    match (find-part parts |title)
                      (:none) (raise "|missing title part")
                      (:some tp)
                        assert= (Result :ok "|你好 WASI") (part-text tp)
                    let
                        files $ find-parts parts |file
                      assert= 1 $ .len files
                      match (.get files 0)
                        (:none) (raise "|missing file part")
                        (:some fp)
                          do
                            assert= (Some |sample.png) (:filename fp)
                            assert= png-bytes $ :data fp
              match
                read-multipart-body req-ok 20 $ assert-type 8 UInt32
                (:ok _) (raise "|expected 413 on oversized multipart body")
                (:err err)
                  assert= 413 $ :status err
              match
                read-multipart-body req-ok 4096 $ assert-type 1 UInt32
                (:ok _) (raise "|expected 400 on max-parts exceeded")
                (:err err)
                  assert= 400 $ :status err
              match
                read-multipart-body req-415 4096 $ assert-type 8 UInt32
                (:ok _) (raise "|expected 415 on wrong Content-Type")
                (:err err)
                  assert= 415 $ :status err
              match
                read-multipart-body req-unclosed 4096 $ assert-type 8 UInt32
                (:ok _) (raise "|expected 400 on missing closing boundary")
                (:err err)
                  assert= 400 $ :status err
              let
                  demo-up-resp $ unwrap-demo! req-ok
                  demo-up-body $ resp-body-string demo-up-resp
                  demo-415-resp $ unwrap-demo! req-415
                assert= 200 $ :status demo-up-resp
                assert= true $ .includes? demo-up-body "|\"hex\":\"89504e4700ff\""
                assert= true $ .includes? demo-up-body "|\"detected_mime\":\"image/png\""
                assert= true $ .includes? demo-up-body "|\"title\":\"你好 WASI\""
                assert= 415 $ :status demo-415-resp
          :schema $ quote $ Fn (-> Unit) (:features :io)
        'run-router-and-demo-tests! $ %{} 'CodeEntry
          :doc "|Verify router matching, 405 Allow, 404, CORS preflight, JWT/Cookie/Role/Cron middlewares, and demo service."
          :code $ quote $ defn run-router-and-demo-tests! ()
            let
                r-health $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/health :headers
                  [] (make-header |X-Request-Id |trace-001) (make-header |Origin |https://console.calcit.org)
                  , :body (HttpBody :empty)
              assert= 200 $ :status r-health
              assert= (Some |trace-001) (resp-header r-health |x-request-id)
              assert= (Some |https://console.calcit.org) (resp-header r-health |access-control-allow-origin)
              assert= (Some |Origin) (resp-header r-health |vary)
              assert= (Some |true) (resp-header r-health |access-control-allow-credentials)
              assert= (Some |nosniff) (resp-header r-health |x-content-type-options)
              assert= (Some |DENY) (resp-header r-health |x-frame-options)
            let
                r-304 $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/health :headers
                  [] $ make-header |If-None-Match "|W/\"health-v1\""
                  , :body (HttpBody :empty)
              assert= 304 $ :status r-304
            let
                r-preflight $ unwrap-demo! $ HttpRequest :method (HttpMethod :options) :path |/api/admin/stats :headers
                  [] (make-header |Origin |https://console.calcit.org) (make-header |Access-Control-Request-Method |GET)
                  , :body (HttpBody :empty)
              assert= 204 $ :status r-preflight
              assert= (Some |https://console.calcit.org) (resp-header r-preflight |access-control-allow-origin)
              assert= (Some |true) (resp-header r-preflight |access-control-allow-credentials)
            let
                r-bad-query $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/tasks?q=%ZZ :headers
                  [] $ make-header |X-Request-Id "|bad id!"
                  , :body (HttpBody :empty)
              assert= 400 $ :status r-bad-query
              match (resp-header r-bad-query |x-request-id)
                (:none)
                  raise "|expected generated X-Request-Id on 400 malformed query"
                (:some rid)
                  assert= 32 $ .len rid
            let
                r-param $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/tasks/item%2099 :headers ([]) :body (HttpBody :empty)
                r-wild $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/static/js/bundle/app.mjs :headers ([]) :body (HttpBody :empty)
                r-405 $ unwrap-demo! $ HttpRequest :method (HttpMethod :delete) :path |/api/tasks/item-99 :headers ([]) :body (HttpBody :empty)
                r-404 $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/does-not-exist :headers ([]) :body (HttpBody :empty)
              assert= 200 $ :status r-param
              assert= true $ .includes? (resp-body-string r-param) "|\"task_id\":\"item 99\""
              assert= 200 $ :status r-wild
              assert= true $ .includes? (resp-body-string r-wild) "|\"filepath\":\"js/bundle/app.mjs\""
              assert= 405 $ :status r-405
              assert= (Some |GET) (resp-header r-405 |allow)
              assert= 404 $ :status r-404
              assert= true $ .includes? (resp-body-string r-404) "|\"code\":\"not_found\""
            let
                now $ floor $ unix-time-ms
                user-p $ AuthPrincipal :subject |alice :roles ([] |user) :issued-at-ms now :expires-at-ms (+ now 60000) :session-id |sid-alice
                admin-p $ AuthPrincipal :subject |admin :roles ([] |user |admin) :issued-at-ms now :expires-at-ms (+ now 60000) :session-id |sid-admin
              match
                sign-jwt-hs256 (demo-jwt-secret) user-p
                (:err e) (raise e)
                (:ok user-jwt)
                  match
                    sign-jwt-hs256 (demo-jwt-secret) admin-p
                    (:err e) (raise e)
                    (:ok admin-jwt)
                      match
                        seal-session (demo-cookie-key) (demo-cookie-name) user-p
                        (:err e) (raise e)
                        (:ok user-cookie)
                          let
                              r-unauth $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/me :headers ([]) :body (HttpBody :empty)
                              r-me-jwt $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/me :headers
                                [] $ make-header |Authorization $ str "|Bearer " user-jwt
                                , :body (HttpBody :empty)
                              r-me-cookie $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/me :headers
                                [] $ make-header |Cookie $ str (demo-cookie-name) |= user-cookie
                                , :body (HttpBody :empty)
                              r-admin-403 $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/admin/stats :headers
                                [] $ make-header |Authorization $ str "|Bearer " user-jwt
                                , :body (HttpBody :empty)
                              r-admin-200 $ unwrap-demo! $ HttpRequest :method (HttpMethod :get) :path |/api/admin/stats :headers
                                [] $ make-header |Authorization $ str "|Bearer " admin-jwt
                                , :body (HttpBody :empty)
                            assert= 401 $ :status r-unauth
                            assert= (Some |Bearer) (resp-header r-unauth |www-authenticate)
                            assert= 200 $ :status r-me-jwt
                            assert= true $ .includes? (resp-body-string r-me-jwt) "|\"subject\":\"alice\""
                            assert= 200 $ :status r-me-cookie
                            assert= true $ .includes? (resp-body-string r-me-cookie) "|\"subject\":\"alice\""
                            assert= 403 $ :status r-admin-403
                            assert= 200 $ :status r-admin-200
              let
                  r-cron-401-missing $ unwrap-demo! $ HttpRequest :method (HttpMethod :post) :path |/_internal/cron/tick :headers ([]) :body (HttpBody :empty)
                  r-cron-401-wrong $ unwrap-demo! $ HttpRequest :method (HttpMethod :post) :path |/_internal/cron/tick :headers
                    [] $ make-header |X-Cron-Secret |wrong-secret
                    , :body (HttpBody :empty)
                  r-cron-200 $ unwrap-demo! $ HttpRequest :method (HttpMethod :post) :path |/_internal/cron/tick :headers
                    [] $ make-header |X-Cron-Secret $ demo-cron-secret
                    , :body (HttpBody :empty)
                assert= 401 $ :status r-cron-401-missing
                assert= 401 $ :status r-cron-401-wrong
                assert= 200 $ :status r-cron-200
                assert= true $ .includes? (resp-body-string r-cron-200) "|\"job\":\"cron-tick\""
              let
                  jwt-only-routes $ []
                    wrap-route
                      bearer-jwt-hs256-middleware $ demo-jwt-secret
                      Route :method (HttpMethod :get) :pattern |/jwt-only :handler $ fn (_c)
                        ok-json $ JsonValue :bool true
                    wrap-route
                      cookie-session-middleware (demo-cookie-key) (demo-cookie-name)
                      Route :method (HttpMethod :get) :pattern |/cookie-only :handler $ fn (_c)
                        ok-json $ JsonValue :bool true
                match
                  sign-jwt-hs256 (demo-jwt-secret) user-p
                  (:err e) (raise e)
                  (:ok ujwt)
                    match
                      serve-http
                        [] $ cors-middleware $ default-cors-config ([] |*)
                        , jwt-only-routes $ HttpRequest :method (HttpMethod :get) :path |/jwt-only :headers
                          [] $ make-header |Authorization $ str "|Bearer " ujwt
                          , :body $ HttpBody :empty
                      (:err e) (raise e)
                      (:ok rj)
                        assert= 200 $ :status rj
                match
                  seal-session (demo-cookie-key) (demo-cookie-name) user-p
                  (:err e) (raise e)
                  (:ok ucookie)
                    match
                      serve-http ([]) jwt-only-routes $ HttpRequest :method (HttpMethod :get) :path |/cookie-only :headers
                        [] $ make-header |Cookie $ str (demo-cookie-name) |= ucookie
                        , :body $ HttpBody :empty
                      (:err e) (raise e)
                      (:ok rc)
                        assert= 200 $ :status rc
          :schema $ quote $ Fn (-> Unit) (:features :io)
        'run-sse-tests! $ %{} 'CodeEntry
          :doc "|Verify pure WHATWG SSE frame formatting, multi-line splitting, CR/LF injection rejection, comment keepalives, and WASI-safe SSE headers across Native and WASI 0.3 command."
          :code $ quote $ defn run-sse-tests! ()
            assert= (Result :ok "|data: hello\n\n")
              format-sse-frame $ sse-data |hello
            assert= (Result :ok "|event: delta\ndata: {\"a\":1}\ndata: {\"b\":2}\n\n")
              format-sse-frame $ sse-named |delta "|{\"a\":1}\n{\"b\":2}"
            assert= (Result :ok "|event: tick\nid: 99\nretry: 5000\ndata: ok\n\n")
              format-sse-frame $ sse-event (Some |tick) (Some |99)
                Some $ assert-type 5000 UInt32
                , |ok
            assert= true $ .err? $ format-sse-frame (sse-named "|bad\nevent" |x)
            assert= true $ .err? $ format-sse-frame
              sse-event None (Some "|badid") None |x
            assert= "|: keepalive\n\n" $ format-sse-comment |keepalive
            let
                hdrs $ sse-headers $ [] (make-header |X-Topic |live)
              assert= 4 $ .len hdrs
          :schema $ quote $ Fn (-> Unit)
        'run-upstream-tests! $ %{} 'CodeEntry
          :doc "|Verify pure WASI outbound HTTP UpstreamConfig builders, 7-variant UpstreamMethod, header sanitization, JSON decoding, and UpstreamErr mapping across Native and WASI 0.3 command."
          :code $ quote $ defn run-upstream-tests! ()
            let
                methods $ [] (UpstreamMethod :get) (UpstreamMethod :post) (UpstreamMethod :put) (UpstreamMethod :delete) (UpstreamMethod :patch) (UpstreamMethod :head) (UpstreamMethod :options)
                cfg0 $ default-upstream-config |inventory
                cfg1 $ with-upstream-bearer cfg0 |tok-xyz
                cfg2 $ with-upstream-limits cfg1 (assert-type 3000 UInt32) (assert-type 65536 UInt32)
                resp $ UpstreamResp :body (.to-utf8-bytes "|{\"items\":[1,2]}") :headers
                  [] $ make-upstream-header |X-Upstream-Node |edge-1
                  , :status $ assert-type 200 UInt16
              assert= 7 $ .len methods
              assert= |inventory $ :upstream cfg2
              assert= (assert-type 3000 UInt32) (:timeout-ms cfg2)
              assert= true $ upstream-resp-ok? resp
              assert= (Some |edge-1) (upstream-resp-header resp |x-upstream-node)
              assert= (Result :ok "|{\"items\":[1,2]}") (upstream-resp-text resp)
              assert= true $ .ok? $ upstream-resp-json resp
              assert= 504 $ :status $ upstream-err->api-error (UpstreamErr :deadline)
              assert= true $ .includes?
                format-upstream-error $ UpstreamErr :capability-denied
                , |CALCIT_HTTP_UPSTREAMS
          :schema $ quote $ Fn (-> Unit)
        'unwrap-demo! $ %{} 'CodeEntry
          :doc "|Invoke buffered demo routes via serve-http and unwrap HttpResponse."
          :code $ quote $ defn unwrap-demo! (req)
            match
              serve-http (demo-middlewares) (demo-core-routes) req
              (:ok resp) resp
              (:err e) (raise e)
          :schema $ quote $ Fn HttpRequest (-> HttpResponse) (:features :io)
          :tags $ #{} :internal
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.test $ :require
          calcit.web.http :refer $ ApiError CookieSpec PageParams RateLimitDecision RateLimitWindow SameSite bad-gateway bad-request check-rate-limit-window clear-cookie-header created-json default-session-cookie-spec error-response etag-matches? forbidden gateway-timeout header headers-named html-response internal-error json-response make-header method-not-allowed mime-type-for-path no-content-response not-found not-modified-response ok-json parse-cookies parse-page-params parse-query payload-too-large percent-decode-utf8 query-first query-int rate-limit-headers read-body-text read-form-body read-json-body respond-with-etag set-cookie-header split-raw-path text-response too-many-requests unauthorized unprocessable unsupported-media-type with-error-request-id with-header with-headers
          calcit.web.auth :refer $ AuthPrincipal base64url->buffer buffer->base64url buffer->hex derive-ed25519-public-key hash-password hash-password-with-salt hex->buffer open-session seal-session seal-session-with-nonce sign-jwt-eddsa sign-jwt-hs256 verify-jwt-eddsa verify-jwt-hs256 verify-password verify-shared-secret
          calcit.web.multipart :refer $ MultipartPart extract-multipart-boundary find-part find-parts parse-multipart-bytes part-text read-multipart-body
          calcit.web.router :refer $ CorsConfig Route WebContext apply-middlewares bearer-jwt-hs256-middleware bearer-or-cookie-auth-middleware cookie-session-middleware cors-middleware cron-secret-middleware default-cors-config match-route-pattern require-role-middleware route-param router-handler security-headers-middleware serve-http wrap-route wrap-routes
          calcit.web.sse :refer $ SseEvent format-sse-comment format-sse-frame sse-data sse-event sse-headers sse-named
          calcit.web.upstream :refer $ UpstreamConfig UpstreamErr UpstreamHeader UpstreamMethod UpstreamResp default-upstream-config format-upstream-error make-upstream-header upstream-err->api-error upstream-resp-header upstream-resp-json upstream-resp-ok? upstream-resp-text with-upstream-bearer with-upstream-limits
          calcit.web.demo :refer $ demo-cookie-key demo-cookie-name demo-core-routes demo-cron-secret demo-jwt-secret demo-middlewares
          calcit.web.auth-routes :refer $ AuthRoutesConfig AuthUserRecord auth-user->public-json default-auth-routes-config make-auth-routes normalize-username validate-password
    'calcit.web.upstream $ %{} 'FileEntry
      :defs $ {}
        'UpstreamConfig $ %{} 'CodeEntry
          :doc "|Typed configuration for a named allowlisted WASI HTTP upstream (CALCIT_HTTP_UPSTREAMS) with default headers, timeout, and response byte cap."
          :code $ quote $ defstruct UpstreamConfig (:upstream String)
            :headers $ List UpstreamHeader
            :timeout-ms UInt32
            :max-response-bytes UInt32
          :schema $ quote StructDef
        'UpstreamErr $ %{} 'CodeEntry
          :doc "|Closed outbound HTTP failure variant returned by calcit:http/upstream@0.1.0."
          :code $ quote $ defenum UpstreamErr (:capability-denied) (:deadline) (:invalid-limit) (:invalid-target) (:request-too-large) (:response-too-large) (:transport String)
          :schema $ quote EnumDef
        'UpstreamHeader $ %{} 'CodeEntry
          :doc "|Raw byte-preserving HTTP header record for calcit:http/upstream@0.1.0."
          :code $ quote $ defstruct UpstreamHeader (:name String) (:value Buffer)
          :schema $ quote StructDef
        'UpstreamMethod $ %{} 'CodeEntry
          :doc "|Full 7-variant REST HTTP method enum for calcit:http/upstream@0.1.0 in exact WIT declaration order."
          :code $ quote $ defenum UpstreamMethod (:get) (:post) (:put) (:delete) (:patch) (:head) (:options)
          :schema $ quote EnumDef
        'UpstreamResp $ %{} 'CodeEntry
          :doc "|Bounded HTTP response record returned by calcit:http/upstream@0.1.0."
          :code $ quote $ defstruct UpstreamResp (:body Buffer)
            :headers $ List UpstreamHeader
            :status UInt16
          :schema $ quote StructDef
        'build-json-upstream-headers $ %{} 'CodeEntry
          :doc "|Merge base and extra UpstreamHeader lists, supplying default JSON Content-Type and Accept headers when absent."
          :code $ quote $ defn build-json-upstream-headers (base-headers extra-headers)
            let
                merged $ .concat base-headers extra-headers
                with-ct $ if (has-upstream-header? merged |content-type) merged $ .concat
                  [] $ make-upstream-header |Content-Type "|application/json; charset=utf-8"
                  , merged
              if (has-upstream-header? with-ct |accept) with-ct $ .concat
                [] $ make-upstream-header |Accept |application/json
                , with-ct
          :schema $ quote $ Fn (List UpstreamHeader) (List UpstreamHeader)
            -> $ List UpstreamHeader
          :tags $ #{} :internal
        'default-upstream-config $ %{} 'CodeEntry
          :doc "|Construct a default UpstreamConfig for named upstream with 10000 ms timeout and 1 MiB (1048576 bytes) response limit."
          :code $ quote $ defn default-upstream-config (upstream)
            UpstreamConfig :upstream upstream :headers ([]) :timeout-ms (assert-type 10000 UInt32) :max-response-bytes $ assert-type 1048576 UInt32
          :schema $ quote $ Fn String (-> UpstreamConfig)
        'delete-upstream $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP DELETE request with an empty body to the configured named upstream."
          :code $ quote $ defn delete-upstream (cfg path extra-headers)
            request-upstream cfg (UpstreamMethod :delete) path extra-headers $ .to-utf8-bytes |
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader)
            -> $ Result UpstreamResp UpstreamErr
        'find-upstream-header-loop $ %{} 'CodeEntry
          :doc "|Tail-recursive case-insensitive lookup of an UpstreamHeader UTF-8 value."
          :code $ quote $ defn find-upstream-header-loop (headers idx total target-lower)
            if (>= idx total) None $ match (.get headers idx)
              (:none) None
              (:some h)
                if
                  =
                    ascii-lower $ :name h
                    , target-lower
                  match
                    .to-utf8 $ :value h
                    (:ok v) (Some v)
                    (:err _) None
                  recur headers (+ idx 1) total target-lower
          :schema $ quote $ Fn (List UpstreamHeader) Number Number String
            -> $ Option String
          :tags $ #{} :internal
        'format-upstream-error $ %{} 'CodeEntry
          :doc "|Format an UpstreamErr variant into a deterministic diagnostic message."
          :code $ quote $ defn format-upstream-error (err)
            match err
              (:capability-denied) "|upstream capability denied; check CALCIT_HTTP_UPSTREAMS allowlist"
              (:deadline) "|upstream HTTP request timed out"
              (:invalid-limit) "|invalid upstream timeout-ms or max-response-bytes limit"
              (:invalid-target) "|invalid upstream name, request path, or restricted HTTP header"
              (:request-too-large) "|upstream HTTP request body exceeds WASI limit"
              (:response-too-large) "|upstream HTTP response body exceeds max-response-bytes limit"
              (:transport msg) (str "|upstream HTTP transport error: " msg)
          :schema $ quote $ Fn UpstreamErr (-> String)
          :tests $ [] $ %{} 'TestEntry (:name |error-formatting-and-api-error-mapping)
            :code $ quote $ do
              assert= true $ .includes?
                calcit.web.upstream/format-upstream-error $ calcit.web.upstream/UpstreamErr :capability-denied
                , |CALCIT_HTTP_UPSTREAMS
              assert= "|upstream HTTP transport error: connection refused" $ calcit.web.upstream/format-upstream-error $ calcit.web.upstream/UpstreamErr :transport "|connection refused"
              assert= 504 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :deadline)
              assert= 502 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :capability-denied)
              assert= 502 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :response-too-large)
              assert= 502 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :transport |reset)
              assert= 413 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :request-too-large)
              assert= 500 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :invalid-limit)
              assert= 500 $ :status $ calcit.web.upstream/upstream-err->api-error (calcit.web.upstream/UpstreamErr :invalid-target)
            :tags $ #{} :pure
        'get-upstream $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP GET request to the configured named upstream."
          :code $ quote $ defn get-upstream (cfg path extra-headers)
            request-upstream cfg (UpstreamMethod :get) path extra-headers $ .to-utf8-bytes |
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader)
            -> $ Result UpstreamResp UpstreamErr
        'has-upstream-header-loop $ %{} 'CodeEntry
          :doc "|Tail-recursive case-insensitive check for header presence in List<UpstreamHeader>."
          :code $ quote $ defn has-upstream-header-loop (headers idx total target-lower)
            if (>= idx total) false $ match (.get headers idx)
              (:none) false
              (:some h)
                if
                  =
                    ascii-lower $ :name h
                    , target-lower
                  , true $ recur headers (+ idx 1) total target-lower
          :schema $ quote $ Fn (List UpstreamHeader) Number Number String (-> Bool)
          :tags $ #{} :internal
        'has-upstream-header? $ %{} 'CodeEntry
          :doc "|Check whether List<UpstreamHeader> contains a header matching name (ASCII case-insensitive)."
          :code $ quote $ defn has-upstream-header? (headers name)
            has-upstream-header-loop headers 0 (.len headers) (ascii-lower name)
          :schema $ quote $ Fn (List UpstreamHeader) String (-> Bool)
          :tags $ #{} :internal
        'head-upstream $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP HEAD request to the configured named upstream."
          :code $ quote $ defn head-upstream (cfg path extra-headers)
            request-upstream cfg (UpstreamMethod :head) path extra-headers $ .to-utf8-bytes |
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader)
            -> $ Result UpstreamResp UpstreamErr
        'make-upstream-header $ %{} 'CodeEntry
          :doc "|Construct an UpstreamHeader with CR/LF stripped from name and UTF-8 value."
          :code $ quote $ defn make-upstream-header (name value)
            UpstreamHeader :name (strip-header-crlf name) :value $ .to-utf8-bytes $ strip-header-crlf value
          :schema $ quote $ Fn String String (-> UpstreamHeader)
          :tests $ [] $ %{} 'TestEntry (:name |header-utf8-and-crlf-sanitization)
            :code $ quote $ let
                h $ calcit.web.upstream/make-upstream-header "|X-Trace\n" "|tok-123\nX-Injected: 1"
                cfg0 $ calcit.web.upstream/default-upstream-config |billing
                cfg $ calcit.web.upstream/with-upstream-bearer cfg0 |secret-jwt
              assert= |X-Trace $ :name h
              assert= (Result :ok "|tok-123X-Injected: 1")
                .to-utf8 $ :value h
              assert= |billing $ :upstream cfg
              assert= 1 $ .len $ :headers cfg
            :tags $ #{} :pure
        'options-upstream $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP OPTIONS request to the configured named upstream."
          :code $ quote $ defn options-upstream (cfg path extra-headers)
            request-upstream cfg (UpstreamMethod :options) path extra-headers $ .to-utf8-bytes |
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader)
            -> $ Result UpstreamResp UpstreamErr
        'patch-upstream-json $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP PATCH request with a UTF-8 JSON body to the configured named upstream."
          :code $ quote $ defn patch-upstream-json (cfg path extra-headers payload)
            let
                hdrs $ build-json-upstream-headers (:headers cfg) extra-headers
                body $ .to-utf8-bytes $ .to-json payload
              send-to-upstream (:upstream cfg) (UpstreamMethod :patch) path hdrs body (:timeout-ms cfg) (:max-response-bytes cfg)
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader) JsonValue
            -> $ Result UpstreamResp UpstreamErr
        'post-upstream-json $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP POST request with a UTF-8 JSON body to the configured named upstream."
          :code $ quote $ defn post-upstream-json (cfg path extra-headers payload)
            let
                hdrs $ build-json-upstream-headers (:headers cfg) extra-headers
                body $ .to-utf8-bytes $ .to-json payload
              send-to-upstream (:upstream cfg) (UpstreamMethod :post) path hdrs body (:timeout-ms cfg) (:max-response-bytes cfg)
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader) JsonValue
            -> $ Result UpstreamResp UpstreamErr
        'put-upstream-json $ %{} 'CodeEntry
          :doc "|Send a bounded HTTP PUT request with a UTF-8 JSON body to the configured named upstream."
          :code $ quote $ defn put-upstream-json (cfg path extra-headers payload)
            let
                hdrs $ build-json-upstream-headers (:headers cfg) extra-headers
                body $ .to-utf8-bytes $ .to-json payload
              send-to-upstream (:upstream cfg) (UpstreamMethod :put) path hdrs body (:timeout-ms cfg) (:max-response-bytes cfg)
          :schema $ quote $ Fn UpstreamConfig String (List UpstreamHeader) JsonValue
            -> $ Result UpstreamResp UpstreamErr
        'request-upstream $ %{} 'CodeEntry
          :doc "|Execute an arbitrary 7-method HTTP request against a configured named WASI upstream."
          :code $ quote $ defn request-upstream (cfg verb path extra-headers body)
            let
                merged-headers $ .concat (:headers cfg) extra-headers
              send-to-upstream (:upstream cfg) verb path merged-headers body (:timeout-ms cfg) (:max-response-bytes cfg)
          :schema $ quote $ Fn UpstreamConfig UpstreamMethod String (List UpstreamHeader) Buffer
            -> $ Result UpstreamResp UpstreamErr
        'send-to-upstream $ %{} 'CodeEntry
          :doc "|Low-level bounded WASI outbound HTTP call routed to a named allowlisted upstream in CALCIT_HTTP_UPSTREAMS."
          :code $ quote $ defwasm-import send-to-upstream (upstream verb path headers body timeout-ms max-bytes) |calcit:http/upstream@0.1.0 |send-to
          :schema $ quote $ Fn String UpstreamMethod String (List UpstreamHeader) Buffer UInt32 UInt32
            -> $ Result UpstreamResp UpstreamErr
        'strip-header-crlf $ %{} 'CodeEntry
          :doc "|Strip CR and LF from outbound header names and values."
          :code $ quote $ defn strip-header-crlf (s)
            .replace (.replace s "|" |) "|\n" |
          :schema $ quote $ Fn String (-> String)
          :tags $ #{} :internal
        'upstream-err->api-error $ %{} 'CodeEntry
          :doc "|Map an UpstreamErr failure into an HTTP gateway ApiError (504 on deadline, 413 on request-too-large, 500 on local config/target bug, 502 on upstream/capability failure)."
          :code $ quote $ defn upstream-err->api-error (err)
            let
                msg $ format-upstream-error err
              match err
                (:deadline) (gateway-timeout msg)
                (:request-too-large) (payload-too-large msg)
                (:invalid-limit) (internal-error msg)
                (:invalid-target) (internal-error msg)
                (:capability-denied) (bad-gateway msg)
                (:response-too-large) (bad-gateway msg)
                (:transport _) (bad-gateway msg)
          :schema $ quote $ Fn UpstreamErr (-> ApiError)
        'upstream-resp-header $ %{} 'CodeEntry
          :doc "|Look up the first response header matching name (ASCII case-insensitive) decoded as UTF-8."
          :code $ quote $ defn upstream-resp-header (resp name)
            let
                hdrs $ :headers resp
              find-upstream-header-loop hdrs 0 (.len hdrs) (ascii-lower name)
          :schema $ quote $ Fn UpstreamResp String
            -> $ Option String
        'upstream-resp-json $ %{} 'CodeEntry
          :doc "|Decode an UpstreamResp body as strict UTF-8 JSON."
          :code $ quote $ defn upstream-resp-json (resp)
            match (upstream-resp-text resp)
              (:err err) (Result :err err)
              (:ok text)
                if (.blank? text) (Result :err "|upstream JSON response body cannot be empty")
                  match (json:parse text)
                    (:ok doc) (Result :ok doc)
                    (:err msg)
                      Result :err $ str "|invalid JSON upstream response body: " msg
          :schema $ quote $ Fn UpstreamResp
            -> $ Result JsonValue String
          :tests $ [] $ %{} 'TestEntry (:name |resp-text-json-and-header-decoding)
            :code $ quote $ let
                ok-resp $ calcit.web.upstream/UpstreamResp :body (.to-utf8-bytes "|{\"id\":42,\"ok\":true}") :headers
                  [] $ calcit.web.upstream/make-upstream-header |Content-Type "|application/json; charset=utf-8"
                  , :status $ assert-type 200 UInt16
                empty-resp $ calcit.web.upstream/UpstreamResp :body (.to-utf8-bytes |) :headers ([]) :status $ assert-type 204 UInt16
                bad-json-resp $ calcit.web.upstream/UpstreamResp :body (.to-utf8-bytes |{broken) :headers ([]) :status $ assert-type 502 UInt16
              assert= true $ calcit.web.upstream/upstream-resp-ok? ok-resp
              assert= false $ calcit.web.upstream/upstream-resp-ok? bad-json-resp
              assert= (Some "|application/json; charset=utf-8") (calcit.web.upstream/upstream-resp-header ok-resp |CONTENT-TYPE)
              assert= (Result :ok "|{\"id\":42,\"ok\":true}") (calcit.web.upstream/upstream-resp-text ok-resp)
              match (calcit.web.upstream/upstream-resp-json ok-resp)
                (:err err) (raise err)
                (:ok doc)
                  assert=
                    JsonValue :object $ {}
                      |id $ JsonValue :number 42
                      |ok $ JsonValue :bool true
                    , doc
              assert= true $ .err? $ calcit.web.upstream/upstream-resp-json empty-resp
              assert= true $ .err? $ calcit.web.upstream/upstream-resp-json bad-json-resp
            :tags $ #{} :pure
        'upstream-resp-ok? $ %{} 'CodeEntry
          :doc "|Return true when UpstreamResp status is in the 2xx success range (200..299)."
          :code $ quote $ defn upstream-resp-ok? (resp)
            and
              >= (:status resp) 200
              < (:status resp) 300
          :schema $ quote $ Fn UpstreamResp (-> Bool)
        'upstream-resp-text $ %{} 'CodeEntry
          :doc "|Decode an UpstreamResp body Buffer into a strict UTF-8 String."
          :code $ quote $ defn upstream-resp-text (resp)
            match
              .to-utf8 $ :body resp
              (:ok text) (Result :ok text)
              (:err msg)
                Result :err $ str "|invalid UTF-8 upstream response body: " msg
          :schema $ quote $ Fn UpstreamResp
            -> $ Result String String
        'with-upstream-bearer $ %{} 'CodeEntry
          :doc "|Return a new UpstreamConfig with an Authorization: Bearer <token> default header appended."
          :code $ quote $ defn with-upstream-bearer (cfg token)
            with-upstream-headers cfg $ [] $ make-upstream-header |Authorization (str "|Bearer " token)
          :schema $ quote $ Fn UpstreamConfig String (-> UpstreamConfig)
        'with-upstream-headers $ %{} 'CodeEntry
          :doc "|Return a new UpstreamConfig with additional default UpstreamHeader entries appended."
          :code $ quote $ defn with-upstream-headers (cfg extra-headers)
            struct-with cfg $ :headers $ .concat (:headers cfg) extra-headers
          :schema $ quote $ Fn UpstreamConfig (List UpstreamHeader) (-> UpstreamConfig)
        'with-upstream-limits $ %{} 'CodeEntry
          :doc "|Return a new UpstreamConfig with explicit timeout-ms and max-response-bytes UInt32 bounds."
          :code $ quote $ defn with-upstream-limits (cfg timeout-ms max-response-bytes)
            UpstreamConfig :upstream (:upstream cfg) :headers (:headers cfg) :timeout-ms timeout-ms :max-response-bytes max-response-bytes
          :schema $ quote $ Fn UpstreamConfig UInt32 UInt32 (-> UpstreamConfig)
      :ns $ %{} 'NsEntry $ :code
        quote $ ns calcit.web.upstream $ :require
          calcit.web.http :refer $ ApiError ascii-lower bad-gateway gateway-timeout internal-error payload-too-large
