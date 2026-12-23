## 0.0.6

Tag new S3 buckets, legacy CUR reports and CUR 2.0 exports with `datadog_cloud_integration=aws`. Existing buckets and reports selected during setup are unchanged.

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
