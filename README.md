# ioc

An ARM64 Python 3.15 Lambda in **us-east-2** downloads six Domains Monitor ZIP
feeds and publishes a separate DuckDB file for each in `s3://ioc-<account>-use2/`:
`full.duckdb`, `quarterlyupdate.duckdb`, `quarterlyremove.duckdb`, and
`malware.duckdb`, plus `dailyupdate.duckdb` and `dailyremove.duckdb` for Watch.
Each file has one table, `dns`, with `sld VARCHAR` and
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
120-second timeout. Reserved concurrency is capped at five as a cost guardrail;
this cap covers all Indicator requests, including pages and saved results.
Requests beyond the cap are throttled; it is not a per-user rate limit.
All four databases must have the metadata table above.
Each database is published independently, so a search concurrent with a build
can see a mixture of feed build times.

After signing in, use the Submit button under Indicator R&D to start a search.
The responsive form validates the final TLD against the current DynamoDB TLD
set and disables submission for invalid or already saved domains. Searches
require an active Cognito session with Indicator membership and a same-origin
empty `POST /dns/<domain>`. Viewing and downloading saved results use
`GET /results/<domain>` and never start a search.
Domains are normalized to lowercase.
If the session expires, data requests return a JSON HTTP 401 response asking
you to reload the page and sign in, rather than redirecting a background fetch
to Cognito. Page navigation still starts the normal sign-in flow.

Successful results are saved to `temporary/<domain>.json` in the database
bucket. Conditional S3 writes reserve the name while searching, preventing
simultaneous searches or overwriting an existing result. Failed searches remove
their reservation; an invocation terminated by Lambda can leave a reservation
until the next successful feed refresh. All Indicator-group users share the
same saved results; there is no per-user isolation. The bucket blocks public
access and uses S3-managed encryption. Limit group membership and AWS access to
the bucket accordingly.

To rerun a saved domain before the next feed refresh, delete only its
`temporary/<domain>.json` object in S3, then use the refresh icon and submit
the domain again. Do not delete the DuckDB files, and do not delete a
reservation while its search is running.

The refresh icon reloads the TLD set
and the alphabetical saved-domain list without starting searches. Select a
domain to view its JSON, or its download icon to save the raw JSON locally.
The result view uses collapsible, counted groups: full SLD matches first,
then subdomain/contains matches, followed by variations grouped by strategy
and permutation. Domains within each group are alphabetical. Matching full
SLD text is highlighted in orange; variation text is highlighted in blue,
without highlighting the TLD. New, expired, and malware badges reflect the
JSON's feed flags; the source is shown once above the results. Omitted
permutation lists still display their count and the 42-match limit notice. Raw
JSON remains available in a collapsed section and through the download icon.
`GET /temporary` lists completed domains; `GET /results/<domain>` loads saved
JSON, with `?download=1` returning an attachment. These endpoints require the
same authenticated Indicator access. Responses that would exceed 5 MiB return
HTTP 413 rather than exceeding Lambda's response limit, and oversized searches
are not saved.

The download Lambda deletes all objects under `temporary/` only after all six
DuckDB files have been built and published.
If any feed fails, saved results are retained. Cleanup failures are reported
as invocation failures. An in-progress search whose reservation was removed
by cleanup cannot publish its result and must be resubmitted. There is no
separate expiration rule for `temporary/`, so a prolonged feed failure can
leave results and reservations in the bucket.

The result follows the matching categories and permutation strategies in the
[reference DNS search](https://github.com/johnlukach/osint/blob/main/code/dns.py).
The input must have exactly two ASCII or punycode labels, and its final label
must be in the `tld` DynamoDB table in the `/account/osint` account in
`us-east-2`. Each invocation reads the current TLD set. The OSINT account's
table resource policy must allow this account to read it.

The input SLD is the label before the dot. Matching and permutation strategies
depend on its length:

| SLD length | Matching and permutation strategies |
|---|---|
| 1-4 | Exact-label and subdomain matches; homoglyph and transposition variations |
| 5 | Adds contains-SLD matching and keyboard replacements |
| 6+ | Also adds omission, repetition, hyphenation, insertion, addition, bitsquatting, and vowel swaps |

Generated permutation candidates shorter than two characters are discarded.
Full SLD, subdomain, and contains-SLD lists are not subject to the 42-match
cap. Each permutation with more than 42 matches reports its count but omits
its match list. The 5 MiB response limit still applies to the complete result.
Results from all feeds are deduplicated by domain. A domain found only in an
update, remove, or malware feed is included. Each match has `new`, `expired`,
and `malware` booleans for exact membership in those respective feeds.
Attribution identifies Domains Monitor as the feed provider, not an independent
threat-intelligence attribution. Matches can appear in more than one category
or permutation; the counts are not additive. The full feed's build time is the top-level
`last_updated`; `feeds` contains the separate metadata for every database.

The JSON records per-feed `copy_seconds`, `cache_hits`, and `search_seconds`,
plus a `merge` time. A cache hit reports zero copy seconds.
CloudWatch logs at `/aws/lambda/indicator` record copy sizes and timings;
logs are retained for seven days. Lambda may discard its cache at any time.
Broad searches can require substantial CPU, temporary storage, and time; the
function returns an error rather than returning an incomplete result.

## Domain Watch

The authenticated Indicator page has **Research** and **Watch** buttons.
Research retains the existing shared, manual searches and uses only the four
original feeds. Watch validates domains against the same TLD table and stores
each watch in the retained `ioc-watch` DynamoDB table in us-east-2. A user can
list, view and delete only their own watches. The email is taken from the
signed-in Cognito ID token when the watch is added; it cannot be entered in
the form. Delete and recreate a watch to use a changed account email.
The table uses paginated key queries, never scans. Watch results are private,
stored separately under `watch/` in S3, and replaced by the latest run; a new
watch has no result until it is processed. Select a watch's download icon to
save its latest raw JSON result; `GET /watch/results/<domain>?download=1`
requires the same authenticated, per-user access as viewing the result.

EventBridge Scheduler invokes the Watch monitor at **02:00 Europe/Berlin**,
one hour after the scheduled download at 01:00. When clocks advance in spring,
02:00 does not exist and Scheduler skips that day's Watch run; when clocks
fall back, Scheduler invokes it once. Manual downloads do not schedule a Watch
run. The downloader invalidates `daily/manifest.json` at the start and
publishes a run-specific manifest only after all six feeds and the Research
cleanup succeed. The monitor requires today's Europe/Berlin date and matching
S3 ETags for both daily databases. Queue workers also verify that their run ID
still matches the manifest. These checks verify the downloaded build, not when
Domains Monitor last updated its source.

The Indicator Lambda processes queued watches with at most two concurrent
queue workers, leaving capacity for the web UI. The queue retries failures
and moves them to a dead-letter queue after three receives. Searches reuse
Research's matching and permutation rules but read only the two daily feeds;
the daily update and remove matches are labeled New and Expired. A run with
no matches saves the empty result and sends no email. A matching run sends a
short email through the Notify gateway in us-east-2, with the same category
counts shown on the site. Variation counts are numbers of matching permutations,
not domain totals. Users can sign in and select the watch to see its complete
Research-style result.
To stay within the Lambda response limit, a watch result whose JSON-encoded
body exceeds 4 MiB fails rather than sending an alert that cannot be viewed.

`/account/notify` in us-east-2 must contain the Notify account ID. The Notify
gateway's resource policy must permit the IOC account, and Notify's us-east-2
sender queue must be enabled and SES ready. Gateway acceptance means queued,
not delivered. Stable request IDs reduce duplicate alerts on retries, but
Notify's delivery is at least once. Failures are recorded in the download and
Indicator CloudWatch logs and the Watch dead-letter queue; no alarms are
configured. A failed or delayed run does not silently reuse an older feed.
After fixing a download failure, re-run the download before the next Watch
schedule.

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
are configured. Do not enable the daily schedule until all six feeds succeed.

```bash
cdk deploy IocStack --profile ioc --require-approval never \
  --parameters IocStack:ScheduleState=ENABLED
```

EventBridge Scheduler invokes daily at **01:00 Europe/Berlin** (CET in winter,
CEST in summer), with no flexible window or automatic retries. The download
Lambda also has asynchronous retries disabled and reserved concurrency one.

### GitHub Actions

`IocCiStack` provisions the `ioc` CodeBuild GitHub Actions runner and a GitHub
OIDC deployment role in us-east-2. The workflow runs on manual dispatch and
monthly at 02:00 UTC on the first day; it tests first and deploys `IocStack`
and `IocCiStack` from the committed `main` branch. It does not deploy on push.
The monthly schedule also refreshes date-stamped layers; it does not refresh
them daily.

The runner uses the existing available GitHub CodeConnections connection named
`ioc`. Its GitHub App installation must have access to `4n6ir/ioc` and
permission to manage webhooks. Bootstrap the runner once:

```bash
cdk deploy IocCiStack --profile ioc --require-approval never \
  --parameters "IocCiStack:GitHubConnectionArn=$(aws codeconnections list-connections \
    --profile ioc --region us-east-2 \
    --query "Connections[?ConnectionName=='ioc' && ProviderType=='GitHub' && ConnectionStatus=='AVAILABLE'].ConnectionArn | [0]" \
    --output text)"
```

Confirm the query returns the intended connection ARN, not `None`. Subsequent
deployments retain the parameter. Set the repository Actions secret `ROLE` to
the `GitHubActionsRoleArn` stack output before running the workflow. The role
trusts only the immutable `4n6ir/ioc` identity on `main`; protect that branch
and restrict who can dispatch workflows or modify the repository. The OIDC
role can assume the account's CDK bootstrap deploy, file-publishing, and lookup
roles. Those bootstrap roles determine its effective deployment permissions;
this is not limited to individual resources in `IocStack`.

The CodeBuild runner service role handles the GitHub connection, source, and
logs; deployment uses the OIDC role. The runner needs access to GitHub, AWS,
npm, and PyPI. The workflow uses the managed CodeBuild standard 7.0 image,
Python 3.13 for tests and synthesis, and the Lambda functions' configured
Python 3.15 runtime. CodeBuild charges for build time. Local uncommitted changes
are not included in GitHub Actions runs.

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
Authenticated requests validate the ID token and check the access-token
session with Cognito. Session cookies use `Secure`, `HttpOnly`, and
`SameSite=Lax`; search, Watch and sign-out POSTs also check the request origin.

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
headers, allow `POST` for searches and sign-out, forward `x-amz-content-sha256`, and disable
caching for all Indicator responses, including redirects and errors. The
search and sign-out buttons use JavaScript to send the required hash for their
empty POST requests. The origin response timeout must accommodate the
120-second search Lambda; a viewer timeout does not cancel a running search.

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