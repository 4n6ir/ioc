# ioc

One ARM64 Python 3.13 Lambda in **us-east-2** downloads the Domains Monitor full
ZIP and publishes **`s3://ioc-<account>-use2/dns.duckdb`**. The DuckDB file has
one table, `dns`, with `sld VARCHAR`, `tld VARCHAR`, and `malware UTINYINT`.
Every valid full-list row is retained.

The final label is the TLD; everything before it is stored in SLD.
For example, `example.co.uk` becomes `example.co, uk`, and `sub.example.com`
becomes `sub.example, com`. Here SLD means the remaining name, not strictly
one DNS label, so no domain labels are lost. Input is lowercased and trimmed;
malformed rows are counted and logged, never logged individually.

`malware` is **1** when the exact normalized domain appears in both the full
list and Domains Monitor's `get/malware/list/text/` feed, and **0** otherwise.
Malware-only names do not add database rows, and subdomains are matched exactly,
not inherited from a parent domain. A small temporary lookup table flags each
batch before insertion; it is not stored in the final database. Duplicate malware
feed entries cannot duplicate full-list rows. Missing, empty, or wholly invalid
malware data fails the build instead of silently setting every flag to zero.

Both feeds are cached in the same S3 bucket for each Europe/Berlin calendar day:

* Full ZIP: `downloads/YYYY-MM-DD.zip`
* Malware text: `downloads/YYYY-MM-DD-malware.txt`

Each cache miss reads the API secret, downloads the feed, and uploads the completed
file to S3. Cache hits read from S3. The ZIP directory is checked before caching;
feed contents are validated while building. Both feeds must be ready before
building. Failed builds leave cached feeds available for another attempt.
S3 access errors and invalid cached feeds fail explicitly.
Objects under `downloads/` expire after seven days via an S3 lifecycle rule.

The ZIP stays compressed on disk while its members are read in bounded 128 MiB
batches into DuckDB. The complete uncompressed feed is never extracted.
DuckDB uses a 6 GB memory limit and four threads; the Lambda has 10 GB
memory and 10 GB temporary storage. Batches are inserted directly into the
final database, preserving source order.
The ZIP is deleted after ingestion, before the final checkpoint. The compressed
ZIP, current batch, and database must collectively fit in `/tmp`.
Insufficient space, corrupt ZIPs, empty results, and build failures raise errors
without replacing the previous S3 object. Multipart upload publishes only a
completed database. Database and secret are retained on stack deletion.

Keeping nearby names together can narrow DuckDB's automatic block min/max
statistics and improve search pruning and compression. Use `ORDER BY`
explicitly if query results need ordering.

## Querying

```sql
SELECT malware FROM dns WHERE sld = ? AND tld = ? LIMIT 1;
```

A returned `0` is a domain present in the full list but absent from the malware
feed. No returned row means the domain is absent from the full list.

## Deploy

Requires the `lukach` CDK bootstrap and the existing ARM64 Python 3.13
`s3://packages-use2-lukach-io/duckdb.zip` layer package.

```bash
source .venv/bin/activate
export JSII_RUNTIME_PACKAGE_CACHE_ROOT="$HOME/.jsii-package-cache"
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
cdk deploy IocStack --profile ioc --require-approval never
```

The Secrets Manager secret **`ioc`** starts as `{}` and uses the AWS-managed
Secrets Manager KMS key (`aws/secretsmanager`). Manually replace its value in
the AWS console with `{"key":"YOUR_API_KEY"}`. Do not put the key in source,
shell commands, or chat. The schedule is initially **disabled**.

After updating the secret, run once to measure the real feed:

```bash
aws lambda invoke --profile ioc --region us-east-2 \
  --function-name ioc-download --cli-binary-format raw-in-base64-out \
  --payload '{}' --cli-read-timeout 900 result.json
```

Check `FunctionError` as well as the response. CloudWatch logs at
`/aws/lambda/ioc-download` include ZIP bytes, expanded bytes, input/rejected and
final row counts, final database bytes, and download/build/upload/total seconds.
Responses also include `cache_hit` and `archive_key`; download time includes
cache upload on a miss or S3 retrieval on a hit.
Malware feed bytes, cache status, download time, unique valid names, rejected rows,
and full-list matches are also returned and logged.
Lambda's REPORT includes peak memory. Logs are retained for one week; no alarms
are configured. Do not enable the daily schedule until the full-feed run succeeds.

```bash
cdk deploy IocStack --profile ioc --require-approval never \
  --parameters IocStack:ScheduleState=ENABLED
```

EventBridge Scheduler invokes daily at **01:00 Europe/Berlin** (CET in winter,
CEST in summer), with no flexible window or automatic retries. Lambda also has
asynchronous retries disabled and reserved concurrency one.

## Indicator container

`indicator/` contains the Python 3.15 Lambda image and its DuckDB dependency.
The `indicator` function uses the Indicator Cognito client and requires the
`Indicator` group. Unauthenticated visitors are redirected to Managed Login;
an existing Dashboard SSO session may be reused while it remains valid. The
authenticated page shows the Indicator R&D heading without
application tiles. Sign-out revokes the Indicator session and clears the shared
Cognito browser login. Existing sessions in other applications may remain active
until they expire or are separately revoked, as noted on the signed-out page.

The function URL is protected by `AWS_IAM`. CloudFront distribution `EEMH064LJA6JG` is permitted to
invoke it; the distribution account ID is read from the SSM parameter
`/account/domains` in **us-east-2**. The URL is stored in
`/ioc/indicator/function-url` in the same region.

The CloudFront distribution is managed separately and must use the function URL
as its origin with a Lambda origin access control (OAC) set to always sign
requests. Coordinate the URL deployment and OAC configuration; access may be
interrupted during the transition. Direct access to the URL requires authorized,
signed IAM requests. For `PUT` and `POST` requests through CloudFront, clients
must send the payload's SHA-256 hash in the `x-amz-content-sha256` header.
CloudFront must forward cookies, query strings, and the `Origin` and `Referer`
headers, allow `POST` for sign-out, forward `x-amz-content-sha256`, and disable
caching for all Indicator responses, including redirects and errors. The
sign-out button uses JavaScript to send the required hash for its empty POST.

The private ECR repository and Lambda execution role are in
`IndicatorRegistryStack`; `IndicatorStack` contains **only** the Lambda
function; and `IndicatorUrlStack` contains the URL, its permissions, and the
SSM parameter. The function has 512 MB of memory and a 30-second timeout. The
execution role reads the shared Cognito parameters and credentials in
`us-east-1`, with `us-west-2` as a fallback; `/account/cognito` in `us-east-2`
identifies their owner. The Cognito RAM shares and the secret and KMS resource
policies must allow the Indicator account and execution role. The shared
credentials secret contains all app-client credentials, not just Indicator's.
The existing downloader remains in `IocStack`.

For the first deployment, with the environment above activated and Docker running:

```bash
cdk deploy IndicatorRegistryStack --exclusively --profile ioc --require-approval never
bash indicator/deploy.sh
cdk deploy IndicatorUrlStack --exclusively --profile ioc --require-approval never
```

For an existing deployment, update `IndicatorRegistryStack` before deploying
the image so its execution role has the Cognito permissions. Coordinate the
`IndicatorUrlStack` update with the separate CloudFront configuration.

For daily image updates, run only `bash indicator/deploy.sh`. It builds a
single-architecture image, pushes it to the private Ohio repository and deploys
only `IndicatorStack` using the image digest. Do not run deployments concurrently.
The `current` tag protects the deployed image; older untagged images expire
seven days after their original push, usually within another 24 hours. The script
first restores the `current` tag to the deployed image if an earlier promotion
failed. Tagged images do not expire automatically.

Read the URL with:

```bash
aws ssm get-parameter --profile ioc --region us-east-2 \
  --name /ioc/indicator/function-url --query Parameter.Value --output text
```

## Observed build

The malware-enabled build on 2026-12-26 published **353,932,146 rows**, including
**757,434 malware matches**, in **3,305,385,984 bytes** (3.08 GiB).
Build time was **192.6 seconds** and total time was **252.4 seconds**.
Peak memory was **9,579 MB** of 10,240 MB. These are single-run measurements;
monitor future runs for runtime, memory, and database growth.

The Lambda timeout is **15 minutes**. The handler reserves the last 30 seconds
when starting new work and
interrupts DuckDB near the deadline; an upload still must finish within the
overall Lambda timeout.