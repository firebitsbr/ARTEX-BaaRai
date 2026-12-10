// Package pqcscan provides a read-only inventory of cryptographic primitives
// in a source tree. A match is a place to read, never a finding by itself:
// callers decide what to record after review. The scanner never opens files
// that normally hold secrets and emits only the matched term by default.
package pqcscan

import "regexp"

// Severity bands, from most to least urgent.
var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

type rule struct {
	id, severity, category, title, advice string
	re                                    *regexp.Regexp
	suppress, escalate, require           *regexp.Regexp
	escalateTo                            string
	applies                               map[string]bool
	redact                                bool
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var (
	pqSignal     = rx(`(?i)(ml-?kem|mlkem|sntrup|x-wing|ml-?dsa|mldsa|slh-?dsa|slhdsa|x25519mlkem768)`)
	cipherSignal = rx(`(?i)(aes-256|aes256|chacha20|gcm)`)
	securityCtx  = rx(`(?i)(sign|signature|password|passwd|secret|token|hmac|integrity|certificate|auth|encrypt|decrypt|verify)`)
	randomCtx    = rx(`(?i)(nonce|key|secret|token|session|crypto|seed|password|salt|iv|random)`)
)

// rules is the built-in catalogue. Patterns are deliberately conservative:
// they point at code to review, not at proof of a vulnerability.
var rules = []rule{
	{id: "prestandard-pq", severity: "critical", category: "pq-prestandard", title: "Pre-standard post-quantum primitive",
		advice: "Draft primitives are not interoperable with the final standards; plan dual-read for any data created with them.",
		re:     rx(`(?i)\b(x25519kyber768\w*|kyber(?:512|768|1024)?|dilithium[235]?|sphincs(?:\+|plus)?)\b`), applies: sigs("code", "config", "manifest")},
	{id: "jwt-none", severity: "critical", category: "signature", title: "Unsigned token algorithm accepted",
		advice: "Remove the unsigned algorithm and require an explicit allow-list of signing algorithms per key.",
		re:     rx(`(?i)alg(?:orithms)?["']?\s*[:=]\s*\[?\s*["']none["']`), applies: sigs("code", "config")},
	{id: "legacy-tls", severity: "critical", category: "protocol", title: "Legacy TLS or SSL version referenced",
		advice: "TLS 1.3 is required for hybrid key exchange; keep older versions only as an explicit legacy fallback.",
		re:     rx(`(?i)\b(SSLv[23]|TLSv1\.[01]|VersionTLS1[01]|PROTOCOL_TLSv1|PROTOCOL_SSLv[23]|TLS1_1_VERSION|SSL3_VERSION)\b`), applies: sigs("code", "config")},
	{id: "des-cipher", severity: "critical", category: "symmetric", title: "DES or triple DES",
		advice: "Use an AEAD such as AES-256-GCM; keep a decrypt-only path for existing records.",
		re:     rx(`(?i)\b(3DES|triple_?des|DES-EDE3?|DESede|DES-(CBC|ECB|CFB|OFB)|TripleDES|EVP_des_)\b`), applies: sigs("code", "config")},
	{id: "rc4-cipher", severity: "critical", category: "symmetric", title: "RC4 stream cipher",
		advice: "Replace with AES-256-GCM or ChaCha20-Poly1305.",
		re:     rx(`(?i)\b(RC4|ARC4|arcfour|EVP_rc4)\b`), applies: sigs("code", "config")},
	{id: "ecb-mode", severity: "critical", category: "symmetric", title: "ECB block mode",
		advice: "ECB has no integrity and leaks structure; prefer an AEAD mode.",
		re:     rx(`(?i)\b(MODE_ECB|modes\.ECB|CipherMode\.ECB|AES/ECB|EVP_aes_\d+_ecb)\b`), applies: sigs("code", "config")},
	{id: "ssh-dss", severity: "critical", category: "signature", title: "DSA SSH key or algorithm",
		advice: "Remove DSA SSH keys and allowed algorithms.",
		re:     rx(`(?i)\bssh-dss\b`), applies: sigs("code", "config", "keyfile")},
	{id: "md5-hash", severity: "low", category: "hash", title: "MD5 referenced",
		advice: "Fine for non-security checksums. For integrity, signatures or passwords use SHA-384+ or an appropriate KDF/MAC.",
		re:     rx(`(?i)\bmd5\b`), escalate: securityCtx, escalateTo: "critical", applies: sigs("code", "config")},
	{id: "sha1-hash", severity: "low", category: "hash", title: "SHA-1 referenced",
		advice: "Fine for fixed protocol identifiers. For signatures, certificates or new MACs use SHA-384+.",
		re:     rx(`(?i)\bsha[-_]?1\b|hmac[-_]?sha1\b`), escalate: securityCtx, escalateTo: "critical", applies: sigs("code", "config")},

	{id: "rsa-transport", severity: "high", category: "key-transport", title: "RSA encryption or key wrapping",
		advice:   "Long-lived secrets protected this way are exposed to record-now/decrypt-later; prefer a hybrid KEM with AES-256-GCM. Keep RSA decrypt for old data until re-encrypted.",
		re:       rx(`(?i)(publicEncrypt|privateDecrypt|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|PKCS1_OAEP|PKCS1_v1_5|RSA-OAEP|RSA1_5|RSAEncryptionPadding|openssl_public_encrypt|openssl_private_decrypt|RSA_DECRYPT_OAEP|RSAES_OAEP)`),
		suppress: pqSignal, applies: sigs("code", "config")},
	{id: "key-agreement", severity: "high", category: "key-exchange", title: "Classical key agreement",
		advice:   "Use a hybrid construction (for example X25519MLKEM768 in TLS) and keep the classical half as fallback.",
		re:       rx(`(?i)(ECDH|ECDHE|createECDH|createDiffieHellman|diffieHellman|KeyAgreement|X25519|X448|curve25519|crypto_box|crypto_scalarmult|SealedBox|nacl\.public|nacl/box|DHKEM|EVP_PKEY_(X25519|DH)|ECDH_compute_key|DH_compute_key|KEY_AGREEMENT|crypto/ecdh)`),
		suppress: pqSignal, applies: sigs("code", "config")},
	{id: "tls-groups-pinned", severity: "high", category: "tls-config", title: "TLS group list without a hybrid group",
		advice:   "Remove the override so the runtime default applies, or put a hybrid ML-KEM group first with a classical fallback.",
		re:       rx(`(?i)(CurvePreferences|curvePreferences|ssl_ecdh_curve|ecdhCurve|ecdh_curves|set_ecdh_curve|jdk\.tls\.namedGroups|setNamedGroups|SSL_CTX_set1_(curves|groups)|ssl-default-(bind|server)-curves|kx_groups|set_groups|DEFAULT_ECDH_CURVE)`),
		suppress: rx(`(?i)(mlkem|\bauto\b)`), applies: sigs("code", "config")},
	{id: "ssh-kex-pinned", severity: "high", category: "ssh-config", title: "SSH key exchange list without a hybrid algorithm",
		advice: "Remove the pin, or place a hybrid post-quantum algorithm first and keep a classical fallback.",
		re:     rx(`(?i)(KexAlgorithms|kex_algorithms|kexAlgs|kex_exchange)`), suppress: rx(`(?i)(mlkem|sntrup)`), applies: sigs("code", "config")},
	{id: "pq-runtime-off", severity: "high", category: "tls-config", title: "Runtime post-quantum key exchange disabled",
		advice: "Remove the switch so the platform hybrid key exchange is used.",
		re:     rx(`(?i)(tlsmlkem\s*=\s*0|tlskyber\s*=\s*0)`), applies: sigs("code", "config")},
	{id: "pgp-encrypt", severity: "high", category: "key-transport", title: "Public-key encryption of archives or messages",
		advice: "Prefer symmetric keys managed by a key service for backups and long-lived archives.",
		re:     rx(`(?i)(gpg\s+[^\n]*(--encrypt|\s-e\b|--recipient)|openpgp\.encrypt|pgp\.encrypt|gpg\.encrypt)`), applies: sigs("code", "config")},
	{id: "embedded-key", severity: "high", category: "secret", title: "Private key material embedded in a file",
		advice: "Do not open or print it. Record the location only and plan rotation through the secret manager.",
		re:     rx(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`), redact: true, applies: sigs("code", "config", "doc")},

	{id: "rsa-signature", severity: "medium", category: "signature", title: "RSA key or signature",
		advice:   "Plan ML-DSA behind an algorithm identifier; verifiers accept both during the transition. Treat encryption uses as higher priority.",
		re:       rx(`(?i)(rsa\.GenerateKey|generateKeyPair(?:Sync)?\(\s*["']rsa|RSA\.generate|RSA\.Create|RSACryptoServiceProvider|SignPSS|SignPKCS1v15|SHA\d+withRSA|RSASSA|RS(256|384|512)|PS(256|384|512)|ssh-rsa|EVP_PKEY_RSA|OPENSSL_KEYTYPE_RSA|RsaPrivateKey|openssl genrsa)`),
		suppress: pqSignal, applies: sigs("code", "config", "keyfile")},
	{id: "ec-signature", severity: "medium", category: "signature", title: "ECDSA, EdDSA or named classical curve",
		advice:   "Plan ML-DSA (or SLH-DSA for long-lived roots) behind an algorithm identifier; verify both formats during the transition.",
		re:       rx(`(?i)(ECDSA|ES(256|384|512)|EdDSA|Ed25519|Ed448|ecdsa\.|ec\.generate_private_key|SHA\d+withECDSA|secp256k1|secp256r1|prime256v1|P-(256|384|521)|nacl\.signing|crypto_sign|ssh-ed25519|EVP_PKEY_EC|OPENSSL_KEYTYPE_EC|elliptic\.genKeyPair)`),
		suppress: pqSignal, applies: sigs("code", "config", "keyfile")},
	{id: "dsa-signature", severity: "medium", category: "signature", title: "DSA signature",
		advice:   "DSA is deprecated for signature generation; move to ML-DSA or an interim algorithm behind an identifier.",
		re:       rx(`(?i)(\bDSA\b|crypto/dsa|dsa\.GenerateKey|SHA\d*withDSA|dsa\.generate_private_key)`),
		suppress: rx(`(?i)(ml|slh|ec|ed|fn)-?dsa`), applies: sigs("code", "config")},
	{id: "cert-generation", severity: "medium", category: "pki", title: "Certificate or key pair generation",
		advice:   "Internal PKI can move to ML-DSA; public certificates remain classical for now and should be recorded as pending.",
		re:       rx(`(?i)(x509\.CreateCertificate|X509v3CertificateBuilder|CertificateRequest\(|openssl req|ssh-keygen|cfssl gencert|step certificate create)`),
		suppress: pqSignal, applies: sigs("code", "config")},
	{id: "kms-asymmetric", severity: "medium", category: "kms", title: "Asymmetric key service algorithm",
		advice: "Use symmetric keys for data encryption and post-quantum key types for signing where the provider offers them.",
		re:     rx(`(?i)(key_spec|KeySpec|keySpec|customer_master_key_spec|SigningAlgorithm|EncryptionAlgorithm|KeyAgreementAlgorithm)\s*[=:]\s*['"]?(RSA_|ECC_|EC_SIGN|RSA_SIGN|RSA_DECRYPT)`), applies: sigs("code", "config")},
	{id: "prototype-pq", severity: "medium", category: "library", title: "Prototype post-quantum library",
		advice: "Prototype libraries are for experiments; use a vetted standard-library or platform implementation in production.",
		re:     rx(`(?i)(liboqs|oqs-provider|open-quantum-safe|import oqs\b|from oqs\b)`), applies: sigs("code", "config", "manifest")},
	{id: "insecure-rng", severity: "medium", category: "randomness", title: "Non-cryptographic random source near a security value",
		advice:  "Use the operating system generator (crypto/rand, secrets, SecureRandom, crypto.randomBytes).",
		re:      rx(`(?i)(Math\.random\(|random\.(random|randint|choice|choices|getrandbits|randrange)\(|java\.util\.Random|rand\.Intn\(|math/rand|mt_rand\(|System\.Random)`),
		require: randomCtx, applies: sigs("code")},

	{id: "cbc-mode", severity: "low", category: "symmetric", title: "CBC block mode",
		advice:   "Not a quantum issue; prefer an AEAD for new data and keep a decrypt-only path for old records.",
		re:       rx(`(?i)(AES/CBC|aes-\d{3}-cbc|MODE_CBC|modes\.CBC|CipherMode\.CBC|EVP_aes_\d+_cbc)`),
		suppress: cipherSignal, applies: sigs("code", "config")},
	{id: "aes-128", severity: "low", category: "symmetric", title: "AES-128 referenced",
		advice:   "Not broken by quantum computers in practice; use AES-256 for new or long-lived data.",
		re:       rx(`(?i)(aes-?128|AES_128|Aes128|EVP_aes_128|keySize\s*[:=]\s*128\b|key_size\s*=\s*128)`),
		suppress: cipherSignal, applies: sigs("code", "config")},
	{id: "pq-present", severity: "info", category: "pq", title: "Post-quantum primitive already referenced",
		advice: "Confirm the implementation is vetted and that any classical fallback is intentional.",
		re:     rx(`(?i)(ml-?kem(?:-(512|768|1024))?|mlkem|ml-?dsa|mldsa|slh-?dsa|x-wing|sntrup761|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)`), applies: sigs("code", "config", "manifest")},
}

func sigs(kinds ...string) map[string]bool {
	m := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		m[k] = true
	}
	return m
}

// libraryAdvisories flags dependencies whose default algorithms are classical
// or whose post-quantum support is limited. Wording is intentionally generic.
var libraryAdvisories = map[string]map[string]string{
	"npm": {
		"jsonwebtoken": "Check signing algorithms; classical RS/ES/PS are common.",
		"jose":         "Check algorithms and whether the installed version supports post-quantum signatures.",
		"node-rsa":     "Classical RSA only; move uses behind a crypto module.",
		"crypto-js":    "Unmaintained; passphrase encryption uses a legacy KDF.",
		"tweetnacl":    "Classical X25519/Ed25519; box construction is exposed to record-now/decrypt-later.",
		"kyber":        "Pre-standard primitive; not interchangeable with the final standard.",
		"eccrypto":     "ECIES encryption; plan a hybrid key encapsulation.",
	},
	"pypi": {
		"cryptography":  "Post-quantum primitives require a recent runtime and library version.",
		"pycryptodome":  "Review RSA/ECC/ECB uses; no post-quantum key exchange.",
		"pycrypto":      "Unmaintained with known issues; replace with a maintained library.",
		"paramiko":      "Check whether the SSH transport negotiates a hybrid key exchange.",
		"pyjwt":         "Review accepted signing algorithms; classical RS/ES/PS are common.",
		"kyber-py":      "Educational implementation; not for production.",
		"liboqs-python": "Prototype bindings; not a production dependency.",
		"nacl":          "Box and sealed box constructions are classically key-agreed.",
	},
	"go": {
		"golang.org/x/crypto":         "Review ssh, nacl/box and curve25519 uses.",
		"github.com/golang-jwt/jwt":   "Review signing methods; classical RS/ES/PS are common.",
		"github.com/cloudflare/circl": "Contains post-quantum primitives; prefer the standard library where available.",
		"liboqs-go":                   "Prototype bindings; not a production dependency.",
	},
	"cargo": {
		"x25519-dalek": "Classical key agreement; hybrid with ML-KEM where available.",
		"rsa":          "Classical RSA; plan a migration for key transport and signatures.",
		"ring":         "No post-quantum key exchange in this provider; check the TLS provider.",
		"aws-lc-rs":    "Provides post-quantum key exchange in recent versions.",
	},
	"maven": {
		"bouncycastle": "Check the version for post-quantum algorithm support.",
		"jjwt":         "Review accepted JWT algorithms.",
	},
	"rubygems": {
		"rbnacl":  "Classical box construction; review consumption.",
		"net-ssh": "Check whether a hybrid key exchange is negotiated.",
	},
	"composer": {
		"phpseclib":        "Review RSA and EC uses.",
		"firebase/php-jwt": "Review accepted signing algorithms.",
	},
	"dotnet": {
		"BouncyCastle.Cryptography": "Check the version for post-quantum support.",
		"SSH.NET":                   "Check negotiated key exchange algorithms.",
	},
}
