use super::*;

fn masked(input: &str, secret: &str) {
    let out = redact(input);
    assert!(!out.contains(secret), "{input:?} -> {out:?}");
    assert!(out.contains(MASK), "{input:?} -> {out:?}");
}

#[test]
fn token_shapes() {
    masked("export K=sk-ant-api03-AbCdEf123456", "AbCdEf123456");
    masked(
        "key sk-proj-abcdefghijklmnopqrstuv",
        "abcdefghijklmnopqrstuv",
    );
    masked("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijkl");
    masked("gho_abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijkl");
    masked(
        "github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz",
        "11ABCDEFG0",
    );
    masked("aws AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE");
}

#[test]
fn headers() {
    for (input, secret) in [
        ("curl -H 'Authorization: Bearer abc123xyz' u", "abc123xyz"),
        ("Authorization: token ghx12345", "ghx12345"),
        ("authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("curl -H \"x-api-key: s3cr3tvalue\" u", "s3cr3tvalue"),
    ] {
        masked(input, secret);
    }
    assert_eq!(
        redact("Authorization: Bearer $TOKEN"),
        "Authorization: Bearer $TOKEN"
    );
}

#[test]
fn key_value_pairs_keep_their_name() {
    assert_eq!(
        redact("password=hunter2hunter2 ok"),
        "password=[REDACTED] ok"
    );
    assert_eq!(
        redact(r#"{"api_key": "abcdefgh12"}"#),
        r#"{"api_key": "[REDACTED]"}"#
    );
    masked("--token=abcdefghijk", "abcdefghijk");
    masked("secret: 12345678", "12345678");
    // Under 8 characters, or a variable: not masked.
    assert_eq!(redact("password=short"), "password=short");
    assert_eq!(redact("token=$GITHUB_TOKEN_X1"), "token=$GITHUB_TOKEN_X1");
}

#[test]
fn url_userinfo_and_curl_login() {
    assert_eq!(
        redact("git clone https://bob:s3cr3t@example.com/r.git"),
        "git clone https://bob:[REDACTED]@example.com/r.git"
    );
    masked("curl -u admin:hunter2pass https://x", "hunter2pass");
    masked("curl -s --user admin:hunter2pass https://x", "hunter2pass");
    // A URL without a password, and socat's -u, stay.
    assert_eq!(
        redact("git clone https://example.com:8080/r"),
        "git clone https://example.com:8080/r"
    );
    assert_eq!(
        redact("socat -u UNIX-CONNECT:/x -"),
        "socat -u UNIX-CONNECT:/x -"
    );
}

#[test]
fn shell_assignments() {
    masked(
        "API_TOKEN=abcdefghijklmnopqrstuvwxyz run",
        "abcdefghijklmnopqrstuvwxyz",
    );
    masked(
        "MYKEY='abcdefghijklmnopqrstuvwxyz'",
        "abcdefghijklmnopqrstuvwxyz",
    );
    let hex = "0123456789abcdef0123456789abcdef01234567";
    masked(&format!("FOO='{hex}' run"), hex);
    masked(&format!("FOO={hex}"), hex);
    // A short value under a secret-looking name, a long one under a plain name.
    assert_eq!(redact("MY_KEY=short"), "MY_KEY=short");
    assert_eq!(
        redact("BRANCH=feature-abcdefghijklmnopqrstuvwxyz"),
        "BRANCH=feature-abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn private_key_block() {
    let t =
        "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\nb";
    assert_eq!(redact(t), format!("a\n{MASK}\nb"));
    // An unterminated block (cut by a length limit) is masked to the end.
    assert_eq!(
        redact("x -----BEGIN PRIVATE KEY-----\nMIIE"),
        format!("x {MASK}")
    );
}

#[test]
fn near_misses_stay() {
    for t in [
        "git show 0123456789abcdef0123456789abcdef01234567",
        "git log --oneline -n 5",
        "socat -u UNIX-CONNECT:/x STDOUT",
        "ls -la /home/user/sk-notes",
        "echo $API_KEY",
    ] {
        assert_eq!(redact(t), t);
    }
}

#[test]
fn idempotent() {
    let once = redact("password=hunter2hunter2 sk-ant-abcdef12");
    assert_eq!(redact(&once), once);
}

#[test]
fn short_named_secrets_are_masked() {
    assert_eq!(redact("TPW='Pw-x1234'; ls"), "TPW='[REDACTED]'; ls");
    assert_eq!(redact("DB_CRED=abcdefgh"), "DB_CRED=[REDACTED]");
    // Short values and other names stay.
    assert_eq!(
        redact("KEY=short NAME=abcdefghij"),
        "KEY=short NAME=abcdefghij"
    );
}

#[test]
fn secret_flags_are_masked() {
    assert_eq!(
        redact(
            "forgejo admin user create --username gb0 --password gb0-pass-1234 --must-change-password=false"
        ),
        "forgejo admin user create --username gb0 --password [REDACTED] --must-change-password=false"
    );
    assert_eq!(
        redact("mysql --password=abcd1234 db"),
        "mysql --password=[REDACTED] db"
    );
    assert_eq!(
        redact("gh auth login --with-token"),
        "gh auth login --with-token"
    );
}

#[test]
fn credential_shapes_found_in_the_shadow_log_are_masked() {
    let cases = [
        (
            "keytool -genkey -keystore debug.keystore -storepass android -keypass android -alias k",
            "keytool -genkey -keystore debug.keystore -storepass [REDACTED] -keypass [REDACTED] -alias k",
        ),
        (
            "keytool -importkeystore -srcstorepass secret1 -deststorepass secret2",
            "keytool -importkeystore -srcstorepass [REDACTED] -deststorepass [REDACTED]",
        ),
        (
            "signingConfigs { debug { storePassword \"android\"; keyPassword \"android\" } }",
            "signingConfigs { debug { storePassword \"[REDACTED]\"; keyPassword \"[REDACTED]\" } }",
        ),
        ("store_password=hunter22 ok", "store_password=[REDACTED] ok"),
        (
            "gpg --batch --passphrase s3cr3t-pp -d f",
            "gpg --batch --passphrase [REDACTED] -d f",
        ),
        (
            "PGPASSWORD=secret psql -h db",
            "PGPASSWORD=[REDACTED] psql -h db",
        ),
        (
            "mysql -uroot -pTopSecret1 db",
            "mysql -uroot -p[REDACTED] db",
        ),
        ("mysql -u root -p db", "mysql -u root -p db"),
        (
            "git clone https://bob:pa55word@git.example.test/r.git",
            "git clone https://bob:[REDACTED]@git.example.test/r.git",
        ),
        (
            r#"fetch(u, {headers: {"Authorization": "Bearer abcdefghij0123456789abcdefghij0123456789abcd"}})"#,
            r#"fetch(u, {headers: {"Authorization": "Bearer [REDACTED]"}})"#,
        ),
        (
            "curl -s -u owner:Pw-x1234 https://h.test/api",
            "curl -s -u owner:[REDACTED] https://h.test/api",
        ),
        (
            "O='-u owner:Pw-x1234'; curl $O x",
            "O='-u owner:[REDACTED]'; curl $O x",
        ),
        (
            r#"echo {\"password\":\"hunter2x\"}"#,
            r#"echo {\"password\":\"[REDACTED]\"}"#,
        ),
    ];
    for (input, want) in cases {
        assert_eq!(redact(input), want, "{input}");
    }
}

#[test]
fn credential_near_misses_stay() {
    for t in [
        "date -u +%H:%M:%S",
        "socat -u UNIX-CONNECT:/var/run/qemu-server/132.serial0 -",
        "mysql -u root -p db",
        "git commit -m 'bearer of bad news'",
        "KEY=abc",
    ] {
        assert_eq!(redact(t), t, "{t}");
    }
}
