# ioc

An ARM64 Python 3.15 Lambda in **us-east-2** downloads four Domains Monitor ZIP
feeds and publishes a separate DuckDB file for each in `s3://ioc-<account>-use2/`:
`full.duckdb`, `quarterlyupdate.duckdb`, `quarterlyremove.duckdb`, and
`malware.duckdb`. Each file has one table, `dns`, with `sld VARCHAR` and
`tld VARCHAR`. Every valid feed row is retained. Each file also has one
`metadata` row containing `feed`, `source`, `last_updated`, `source_count`,
and `row_count`. `last_updated` is the UTC database build time, not the
upstream feed or domain registration time. The sole source is Domains Monitor.
Databases use the DuckDB v1.4.0 storage format.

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
available for another attempt.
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

## Indicator search

The ARM64 Python 3.15 Lambda `indicator` reads all four databases from S3 into
its 10 GB `/tmp` storage on a cold invocation. Warm invocations reuse a
database only when its S3 ETag, last-modified time, and size still match;
changed files are downloaded again. It has 10 GB memory and a
120-second timeout. All four databases must have the metadata table above.
Each database is published independently, so a search concurrent with a build
can see a mixture of feed build times.

After signing in, `GET /dns/Lukach.io` returns the search result as JSON.
The endpoint requires membership in the Indicator group; results are not
written to S3. Domains are normalized to lowercase. Responses that would
exceed 5 MiB return HTTP 413 rather than exceeding Lambda's response limit.

The result follows the matching categories and permutation strategies in the
[reference DNS search](https://github.com/johnlukach/osint/blob/main/code/dns.py).
The input must have exactly two ASCII or punycode labels, and its final label
must be in the `tld` DynamoDB table in the `/account/osint` account in
`us-east-2`. Each invocation reads the current TLD set. The OSINT account's
table resource policy must allow this account to read it.
Results from all feeds are deduplicated by domain. A domain found only in an
update, remove, or malware feed is included. Each match has `new`, `expired`,
and `malware` booleans for exact membership in those respective feeds.
Attribution identifies Domains Monitor as the feed provider, not an independent
threat-intelligence attribution. Each category or permutation with more than
42 matches reports its count but omits its match list, except `sld_exact`,
which is not capped. The full feed's build time is the top-level
`last_updated`; `feeds` contains the separate metadata for every database.

The JSON records per-feed `copy_seconds`, `cache_hits`, and `search_seconds`,
plus a `merge` time. A cache hit reports zero copy seconds.
CloudWatch logs at `/aws/lambda/indicator` record copy sizes and timings;
logs are retained for seven days. Lambda may discard its cache at any time.
Broad searches can require substantial CPU, temporary storage, and time; the
function returns an error rather than returning an incomplete result.

## Deploy

Requires the `lukach` CDK bootstrap and the shared ARM64 Python 3.15 layer
packages `s3://packages-use2-lukach-io/python3.15/duckdb.zip` and
`python3.15/PyJWT.zip`.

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

## Indicator

`indicator/` contains the ARM64 Python 3.15 Lambda code. DuckDB and PyJWT with
cryptography are supplied by layers published from the shared S3 packages.
Their descriptions contain the UTC deployment date. Run `cdk deploy IocStack
--profile ioc --require-approval never` daily to publish new layer versions;
the date alone does not schedule a deployment, and package updates on the same
day do not automatically trigger another layer replacement.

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

The function, layers, execution role, URL, permissions, and SSM parameter
are managed in `IocStack`. The execution role reads shared Cognito parameters
and credentials in
`us-east-1`, with `us-west-2` as a fallback; `/account/cognito` in `us-east-2`
identifies their owner. The Cognito RAM shares and the secret and KMS resource
policies must allow the Indicator account and execution role. The shared
credentials secret contains all app-client credentials, not just Indicator's.

Read the URL with:

```bash
aws ssm get-parameter --profile ioc --region us-east-2 \
  --name /ioc/indicator/function-url --query Parameter.Value --output text
```

The downloader timeout is **15 minutes**. The handler reserves the last 30 seconds
when starting new work and
interrupts DuckDB near the deadline; an upload still must finish within the
overall Lambda timeout.