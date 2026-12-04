# SecureFin Sensitive Data Storage Module

A localhost prototype for ITS68504 Q3. A customer can register, sign in, and create, view or update one fictional bank record. Administrators can manage customer account status and review audit metadata. The two roles use separate pages and permissions.

## Setup on Windows

Install JDK 21 or later, Maven 3.9, and PostgreSQL with its command-line tools on PATH. Run the commands from the project directory in PowerShell. Keep PostgreSQL bound to localhost. Use a new database and demo credentials.

First connect as your PostgreSQL setup user with `psql -U postgres -d postgres`. Run these commands inside psql:

```sql
CREATE ROLE securefin_app LOGIN;
\password securefin_app
CREATE DATABASE securefin;
\quit
```

Apply the schema as its owner. The runtime role receives separate permissions and cannot create administrators or update/delete audit entries.

```powershell
psql -U postgres -d securefin -v ON_ERROR_STOP=1 -f db/schema.sql
mvn clean package
```

Make a private directory outside the checkout. Restrict it to your user or the application service account using operating system permissions. Create the two PKCS12 stores. Enter different passwords at the prompts.

```powershell
$privateDir = Join-Path $env:LOCALAPPDATA 'SecureFinDemo'
New-Item -ItemType Directory -Force $privateDir | Out-Null
$tlsFile = Join-Path $privateDir 'localhost.p12'
$dataFile = Join-Path $privateDir 'records.p12'
keytool -genkeypair -alias securefin-local -keyalg RSA -keysize 3072 -validity 30  -dname "CN=localhost" -ext "SAN=DNS:localhost,IP:127.0.0.1" -storetype PKCS12 -keystore $tlsFile
keytool -genseckey -alias records-v1 -keyalg AES -keysize 256 -storetype PKCS12 -keystore $dataFile
keytool -exportcert -rfc -alias securefin-local -keystore $tlsFile -file (Join-Path $privateDir 'localhost.pem')
```

Trust the exported development certificate in your local browser or operating-system trust store before opening the portal. Keep certificate verification enabled. The TLS and encryption stores serve different purposes. Protect both and keep a backup of the record encryption keys.

Set the runtime environment variables in the same PowerShell session:

```powershell
$env:SF_TLS_STORE = [uri]::new($tlsFile).AbsoluteUri
$env:SF_DATA_STORE = $dataFile
$env:SF_TLS_PASSWORD = Read-Host 'TLS store password' -MaskInput
$env:SF_DATA_PASSWORD = Read-Host 'Record store password' -MaskInput
$env:SF_DB_PASSWORD = Read-Host 'Runtime database password' -MaskInput
```

`-MaskInput` requires PowerShell 7. Keep these variables private and close this shell after the demonstration. `SF_ACTIVE_KEY` defaults to `records-v1`. To rotate, add a new AES-256 alias to the record store, set `SF_ACTIVE_KEY` to that alias and restart. Subsequent writes use the new alias. Earlier records still need their original aliases until rewritten. This prototype does not include background migration.

## Provision an administrator

Run `java -jar target/securefin-1.0.0.jar --admin-verifier` in an interactive terminal. Enter a demo password. Insert the printed verifier using the database setup user. Treat the verifier as credential material. Use a fresh administrator username and email.

```sql
INSERT INTO accounts (username, email, password_hash, role)
VALUES ('demo-admin', 'admin@example.test', '<paste verifier here>', 'ADMIN');
```

Then run `java -jar target/securefin-1.0.0.jar` and open [https://localhost:8443](https://localhost:8443). Register a fictional customer; create the record with a number such as `0012345678`. Sign in as administrator in a separate browser profile. Disable the customer, then refresh the customer's existing session. Re-enable the account, sign in again and confirm that the record remains.

## Security and verification

The prototype uses an in-memory throttle and starter password blocklist. Audit review displays the latest 100 events and customer management displays up to 200 customers. The demo assumes a single application instance and simulated data.
