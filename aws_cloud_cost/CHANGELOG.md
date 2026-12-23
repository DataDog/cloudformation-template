## 0.0.6

Tag S3 buckets created for legacy CUR and CUR 2.0 with `datadog_integration_managed=true`. Existing buckets selected during setup are unchanged.

## 0.0.5

Conditionally add capacity reservation and IAM principal columns to the CUR 2.0 query when the corresponding table configurations are enabled.

## 0.0.4

Add optional CUR 2.0 table configurations for including capacity reservation and IAM principal data.

## 0.0.3

Fix IAM policy creation by replacing `/` with `_` in the report prefix when building the policy name.

## 0.0.2

Add `cur2-main.yaml` template for CUR 2.0 setup.

## 0.0.1

Initial version
