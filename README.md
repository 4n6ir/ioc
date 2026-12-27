# ioc

One ARM64 Python 3.13 Lambda in **us-east-2** downloads four Domains Monitor ZIP
feeds and publishes a separate DuckDB file for each in `s3://ioc-<account>-use2/`:
`full.duckdb`, `quarterlyupdate.duckdb`, `quarterlyremove.duckdb`, and
`malware.duckdb`. Each file has one table, `dns`, with `sld VARCHAR` and
`tld VARCHAR`. Every valid feed row is retained.
Databases use the DuckDB v1.4.0 storage format and can be read by DuckDB
1.4 and newer, including DuckDB 2.x.

The old `dns.duckdb` object is not deleted or updated; consumers should switch
to `full.duckdb`.

The final label is the TLD; everything before it is stored in SLD.
For example, `example.co.uk` becomes `example.co, uk`, and `sub.example.com`
becomes `sub.example, com`. Here SLD means the remaining name, not strictly
one DNS label, so no domain labels are lost. Input is lowercased and trimmed;
malformed rows are counted and logged, never logged individually.

Each ZIP is cached in the same S3 bucket as `downloads/YYYY-MM-DD-<feed>.zip`
for each Europe/Berlin calendar day, for example `downloads/2026-12-27-full.zip`.
A cache miss reads the API secret, downloads the feed, and uploads the completed
file to S3. Cache hits read from S3. The ZIP directory is checked before caching;
feed contents are validated while building. Failed builds leave the cached feed
available for another attempt. The previous `downloads/YYYY-MM-DD.zip` cache
is not reused and will expire under the existing lifecycle rule.
S3 access errors and invalid cached feeds fail explicitly.
Objects under `downloads/` expire after seven days via an S3 lifecycle rule.

The ZIP stays compressed on disk while its members are read in bounded 128 MiB
batches into DuckDB. The complete uncompressed feed is never extracted.
DuckDB uses a 6 GB memory limit and four threads; the Lambda has 10 GB
memory and 10 GB temporary storage. Batches are inserted directly into the
final database, preserving source order.
The ZIP is deleted after ingestion, before the final checkpoint. The compressed
ZIP, current batch, and database must collectively fit in `/tmp`.
Feeds are processed sequentially in the order listed above. Insufficient space,
corrupt ZIPs, empty results, and build failures leave the affected previous S3
database unchanged. Each successful feed is published independently; failures are
logged and the other feeds are attempted before the invocation reports failure.
The Lambda's overall 15-minute timeout still limits how many feeds can complete.
Multipart upload publishes only a completed database. Databases and secret are
retained on stack deletion.

Keeping nearby names together can narrow DuckDB's automatic block min/max
statistics and improve search pruning and compression. Use `ORDER BY`
explicitly if query results need ordering.

## Querying

```sql
SELECT 1 FROM dns WHERE sld = ? AND tld = ? LIMIT 1;
```

A returned row means the domain is present in that file's feed; no row means it
is absent from that feed.

## Deploy

Requires the `lukach` CDK bootstrap and the existing ARM64 Python 3.13
`s3://packages-use2-lukach-io/duckdb.zip` layer package.

On a new stack, disable the schedule until the API secret is set:

```bash
source .venv/bin/activate
export JSII_RUNTIME_PACKAGE_CACHE_ROOT="$HOME/.jsii-package-cache"
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
cdk deploy IocStack --profile ioc --require-approval never \
  --parameters IocStack:ScheduleState=DISABLED
```

The Secrets Manager secret **`ioc`** starts as `{}` and uses the AWS-managed
Secrets Manager KMS key (`aws/secretsmanager`). Manually replace its value in
the AWS console with `{"key":"YOUR_API_KEY"}`. Do not put the key in source,
shell commands, or chat. The CDK parameter defaults to **enabled** for new
stacks. Existing stacks retain their parameter value on deployments unless it
is explicitly changed.

After updating the secret, run once to measure the real feeds:

```bash
aws lambda invoke --profile ioc --region us-east-2 \
  --function-name ioc-download --cli-binary-format raw-in-base64-out \
  --payload '{}' --cli-read-timeout 900 result.json
```

Check `FunctionError` as well as the response. CloudWatch logs at
`/aws/lambda/ioc-download` include ZIP bytes, expanded bytes, input/rejected and
final row counts, final database bytes, and download/build/upload/total seconds
for each feed. Successful responses are keyed by feed and include `cache_hit`
and `archive_key`; download time includes cache upload on a miss or S3 retrieval
on a hit. If any feed fails, the invocation reports an error listing failed
feeds; individual successes and failure details are in the logs.
Lambda's REPORT includes peak memory. Logs are retained for one week; no alarms
are configured. Do not enable the daily schedule until all four feeds succeed.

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

The previous malware-enabled build on 2026-12-26 published **353,932,146 rows**, including
**757,434 malware matches**, in **3,305,385,984 bytes** (3.08 GiB).
Build time was **192.6 seconds** and total time was **252.4 seconds**.
Peak memory was **9,579 MB** of 10,240 MB. These are single-run measurements
for the previous schema; monitor future runs for runtime, memory, and database growth.

The Lambda timeout is **15 minutes**. The handler reserves the last 30 seconds
when starting new work and
interrupts DuckDB near the deadline; an upload still must finish within the
overall Lambda timeout.