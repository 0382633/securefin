# SecureFin Sensitive Data Storage Module

**SecureFin Data Storage Module Prototype**

A customer can register, sign in, and create, view or update one fictional bank record. Administrators can manage customer account status and review audit metadata. The two roles use separate pages and permissions.

## Demo

This project includes the source, Maven build, PostgreSQL schema and Windows launcher. Install JDK 21 or later, Maven and PostgreSQL. Keep PostgreSQL running on port 5432.

1. Extract the project ZIP.
2. Double-click `Start-Demo.cmd`. It builds the JAR with Maven if it is missing. To build separately or rebuild after modifying source code, run `mvn package` in the extracted folder.
3. On first run, enter your local PostgreSQL `postgres` password and choose whether to trust the generated localhost certificate.
4. Open [https://localhost:8444](https://localhost:8444).

Later runs reuse the build and demo database. The manual setup below is optional.

| Role | Username | Preset password |
| --- | --- | --- |
| Customer | demo-customer | SecureFin-Customer-2026! |
| Administrator | demo-admin | SecureFin-Admin-2026! |

Only use these accounts with fictional data. The launcher uses a separate securefin_demo database and stores its generated runtime credentials and keys under the Windows user profile. The application listens on loopback. Later launches reuse those settings.

## Optional Manual Setup

Install JDK 21 or later, Maven 3.9, and PostgreSQL with its command-line tools on PATH. Run the commands from the project directory in PowerShell. Keep PostgreSQL bound to localhost. Use a new database and demo credentials.

Connect as your PostgreSQL setup user with `psql -h 127.0.0.1 -U postgres -d postgres`. Run each command separately inside psql. For `\password securefin_app`, finish both password prompts before entering the next command.

```sql
CREATE ROLE securefin_app LOGIN;
\password securefin_app
CREATE DATABASE securefin;
\quit
```

Apply the schema as its owner. The runtime role receives separate permissions and cannot create administrators or update/delete audit entries.

```powershell
psql -h 127.0.0.1 -U postgres -d securefin -v ON_ERROR_STOP=1 -f db/schema.sql
```

Once the schema command succeeds, build the app:

```powershell
mvn clean package
```

Make a private directory outside the checkout. Restrict it to your user or the application service account using operating system permissions. Create the two PKCS12 stores. Run each keytool command separately and finish any password prompts before running the next one. Use different passwords for the two stores.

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

Set the runtime environment variables in the same PowerShell session. The hidden password prompts work in Windows PowerShell 5.1 and PowerShell 7.

```powershell
$env:SF_TLS_STORE = [uri]::new($tlsFile).AbsoluteUri
$env:SF_DATA_STORE = $dataFile
$env:SF_TLS_PASSWORD = [Net.NetworkCredential]::new('', (Read-Host -Prompt 'TLS store password' -AsSecureString)).Password
$env:SF_DATA_PASSWORD = [Net.NetworkCredential]::new('', (Read-Host -Prompt 'Record store password' -AsSecureString)).Password
$env:SF_DB_PASSWORD = [Net.NetworkCredential]::new('', (Read-Host -Prompt 'Runtime database password' -AsSecureString)).Password
```

Keep these variables private and close this shell after the demonstration. `SF_ACTIVE_KEY` defaults to `records-v1`. To rotate, add a new AES-256 alias to the record store, set `SF_ACTIVE_KEY` to that alias and restart. Subsequent writes use the new alias. Earlier records still need their original aliases until rewritten. This prototype does not include background migration.

### Provision an administrator

Run `java -jar target/securefin-1.0.0.jar --admin-verifier` in an interactive terminal. Enter a demo password. Insert the printed verifier using the database setup user. Treat the verifier as credential material. Use a fresh administrator username and email.

```sql
INSERT INTO accounts (username, email, password_hash, role)
VALUES ('demo-admin', 'admin@example.test', '<paste verifier here>', 'ADMIN');
```

Then run `java -jar target/securefin-1.0.0.jar` and open [https://localhost:8443](https://localhost:8443). Register a fictional customer; create the record with a number such as `0012345678`. Sign in as administrator in a separate browser profile. Disable the customer, then refresh the customer's existing session. Re-enable the account, sign in again and confirm that the record remains.