# CloudVision_deploy.py
# Deploys a 9-service serverless image-analysis stack on AWS
# Services: S3, Lambda, Rekognition, DynamoDB, SNS, API Gateway v2, CloudWatch (Logs+Alarm), IAM, SQS (DLQ)

import boto3
import json
import time
import uuid
import zipfile
import io
import botocore
import random
import string
from botocore.exceptions import ClientError

# ---------- Config ----------
SESSION = boto3.session.Session()
REGION = SESSION.region_name or "us-east-1"

s3 = boto3.client("s3", region_name=REGION)
dynamodb = boto3.client("dynamodb", region_name=REGION)
sns = boto3.client("sns", region_name=REGION)
lambda_client = boto3.client("lambda", region_name=REGION)
iam = boto3.client("iam", region_name=REGION)
apigw = boto3.client("apigatewayv2", region_name=REGION)
cloudwatch = boto3.client("cloudwatch", region_name=REGION)
logs = boto3.client("logs", region_name=REGION)
sqs = boto3.client("sqs", region_name=REGION)

# Uniqueness suffix
SUFFIX = ''.join(random.choices(string.ascii_lowercase + string.digits, k=6))

STACK_NAME = f"cloudvision-ai-{SUFFIX}"
BUCKET_NAME = f"{STACK_NAME}-bucket"
TABLE_NAME = f"{STACK_NAME}-results"
TOPIC_NAME = f"{STACK_NAME}-alerts"
ROLE_NAME = f"{STACK_NAME}-lambda-role"
FUNC_NAME = f"{STACK_NAME}-function"
API_NAME = f"{STACK_NAME}-api"
LOG_GROUP = f"/aws/lambda/{FUNC_NAME}"
QUEUE_NAME = f"{STACK_NAME}-dlq"

# ---------- Helpers ----------
def info(msg): print(f"ℹ️  {msg}")
def ok(msg): print(f"✅ {msg}")
def warn(msg): print(f"⚠️ {msg}")
def err(msg): print(f"❌ {msg}")

def ensure_log_group(log_group):
    try:
        logs.create_log_group(logGroupName=log_group)
        ok(f"Created log group {log_group}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceAlreadyExistsException":
            info(f"Log group exists: {log_group}")
        else:
            raise

# ---------- 1) S3 Bucket ----------
def create_bucket(bucket):
    try:
        if REGION == "us-east-1":
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": REGION}
            )
        ok(f"Created S3 bucket: {bucket}")
    except ClientError as e:
        if e.response["Error"]["Code"] in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            warn(f"S3 bucket already exists or owned: {bucket}")
        else:
            raise
    return bucket

# ---------- 2) DynamoDB Table ----------
def create_table(table):
    try:
        dynamodb.create_table(
            TableName=table,
            KeySchema=[{"AttributeName": "ImageName", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "ImageName", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST"
        )
        ok(f"Creating DynamoDB table: {table} (waiting until ACTIVE)")
        waiter = dynamodb.get_waiter("table_exists")
        waiter.wait(TableName=table)
        ok(f"DynamoDB table ACTIVE: {table}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceInUseException":
            info(f"DynamoDB table exists: {table}")
        else:
            raise
    return table

# ---------- 3) SNS Topic ----------
def create_topic(name):
    resp = sns.create_topic(Name=name)
    topic_arn = resp["TopicArn"]
    ok(f"Created SNS topic: {topic_arn}")
    return topic_arn

# ---------- 4) SQS Queue (DLQ) ----------
def create_dlq(name):
    resp = sqs.create_queue(QueueName=name)
    queue_url = resp["QueueUrl"]
    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])
    queue_arn = attrs["Attributes"]["QueueArn"]
    ok(f"Created SQS DLQ: {queue_arn}")
    return queue_url, queue_arn

# ---------- 5) IAM Role for Lambda ----------
def ensure_lambda_role(role_name):
    assume_role_policy = {
        "Version":"2012-10-17",
        "Statement":[
            {
                "Effect":"Allow",
                "Principal":{"Service":"lambda.amazonaws.com"},
                "Action":"sts:AssumeRole"
            }
        ]
    }
    arn = None
    try:
        role = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(assume_role_policy)
        )
        ok(f"Created IAM role: {role_name}")
        arn = role["Role"]["Arn"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "EntityAlreadyExists":
            info(f"IAM role exists: {role_name}")
            arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
        else:
            raise

    # Attach policies (broad for demo)
    managed = [
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
        "arn:aws:iam::aws:policy/AmazonRekognitionReadOnlyAccess",
        "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        "arn:aws:iam::aws:policy/AmazonSNSFullAccess",
        "arn:aws:iam::aws:policy/CloudWatchFullAccess",
        "arn:aws:iam::aws:policy/AmazonSQSFullAccess",
    ]
    for p in managed:
        try:
            iam.attach_role_policy(RoleName=role_name, PolicyArn=p)
        except ClientError:
            pass

    # Allow PutObject tagging used by Rekognition (not strictly needed here but fine)
    # Give a moment for role to propagate
    info("Waiting 10s for IAM role propagation...")
    time.sleep(10)
    return arn

# ---------- 6) Lambda Function (ingest + API) ----------
def build_lambda_zip(table_name, topic_arn):
    code = f"""import json, boto3, os

dynamodb = boto3.client('dynamodb')
rekognition = boto3.client('rekognition')
sns = boto3.client('sns')

TABLE = '{table_name}'
TOPIC_ARN = '{topic_arn}'

def _respond(status, body):
    return {{
        "statusCode": status,
        "headers": {{"Content-Type":"application/json"}},
        "body": json.dumps(body)
    }}

def _analyze_and_store(bucket, key):
    # Rekognition labels + moderation
    labels_resp = rekognition.detect_labels(
        Image={{"S3Object": {{"Bucket": bucket, "Name": key}}}},
        MaxLabels=10
    )
    mod_resp = rekognition.detect_moderation_labels(
        Image={{"S3Object": {{"Bucket": bucket, "Name": key}}}}
    )

    labels = [l["Name"] for l in labels_resp.get("Labels", [])]
    moderation = [m["Name"] for m in mod_resp.get("ModerationLabels", [])]

    # Store to DynamoDB
    dynamodb.put_item(
        TableName=TABLE,
        Item={{
            "ImageName": {{"S": key}},
            "Labels": {{"S": json.dumps(labels)}},
            "Moderation": {{"S": json.dumps(moderation)}}
        }},
    )

    # Alert if unsafe content
    if moderation:
        sns.publish(TopicArn=TOPIC_ARN, Message=f"Unsafe content in {{key}}: {{', '.join(moderation)}}")

def lambda_handler(event, context):
    # If S3 trigger
    if "Records" in event and event["Records"] and event["Records"][0].get("eventSource") == "aws:s3":
        for r in event["Records"]:
            bucket = r["s3"]["bucket"]["name"]
            key = r["s3"]["object"]["key"]
            _analyze_and_store(bucket, key)
        return {{"status": "processed"}}

    # If HTTP API (GET /image?name=xyz or GET /images)
    # API Gateway v2 adds 'requestContext' with 'http'
    if "requestContext" in event and "http" in event["requestContext"]:
        method = event["requestContext"]["http"]["method"]
        params = event.get("queryStringParameters") or {{}}
        if method == "GET" and "name" in params:
            name = params["name"]
            resp = dynamodb.get_item(TableName=TABLE, Key={{"ImageName": {{"S": name}}}})
            item = resp.get("Item")
            if not item:
                return _respond(404, {{"message":"not found"}})
            out = {{
                "ImageName": item["ImageName"]["S"],
                "Labels": json.loads(item["Labels"]["S"]),
                "Moderation": json.loads(item["Moderation"]["S"]),
            }}
            return _respond(200, out)
        elif method == "GET":
            # List first 25 results
            scan = dynamodb.scan(TableName=TABLE, Limit=25)
            items = []
            for it in scan.get("Items", []):
                items.append({{
                    "ImageName": it["ImageName"]["S"],
                    "Labels": json.loads(it["Labels"]["S"]),
                    "Moderation": json.loads(it["Moderation"]["S"]),
                }})
            return _respond(200, {{"items": items}})
        return _respond(400, {{"message":"bad request"}})

    return {{"status": "ignored"}}
"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("lambda_function.py", code)
    buf.seek(0)
    return buf.read()

def create_lambda(role_arn, table_name, topic_arn, dlq_arn):
    pkg = build_lambda_zip(table_name, topic_arn)
    try:
        resp = lambda_client.create_function(
            FunctionName=FUNC_NAME,
            Runtime="python3.11",
            Role=role_arn,
            Handler="lambda_function.lambda_handler",
            Code={"ZipFile": pkg},
            Timeout=30,
            MemorySize=256,
            DeadLetterConfig={"TargetArn": dlq_arn},
            Environment={"Variables": {"REGION": REGION}}
        )
        ok(f"Created Lambda: {FUNC_NAME}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceConflictException":
            info(f"Lambda exists: {FUNC_NAME} (updating code)")
            lambda_client.update_function_code(FunctionName=FUNC_NAME, ZipFile=pkg)
        else:
            raise
    ensure_log_group(LOG_GROUP)
    return FUNC_NAME

# ---------- 7) S3 -> Lambda Notification ----------
def allow_s3_invoke(bucket_arn):
    sid = f"s3invoke{SUFFIX}"
    try:
        lambda_client.add_permission(
            FunctionName=FUNC_NAME,
            StatementId=sid,
            Action="lambda:InvokeFunction",
            Principal="s3.amazonaws.com",
            SourceArn=bucket_arn
        )
        ok("Granted S3 permission to invoke Lambda")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceConflictException":
            info("S3 invoke permission already set")
        else:
            raise

def set_bucket_notification(bucket, func_arn):
    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "LambdaFunctionConfigurations": [
                {
                    "LambdaFunctionArn": func_arn,
                    "Events": ["s3:ObjectCreated:*"]
                }
            ]
        }
    )
    ok("Configured S3 -> Lambda event trigger")

# ---------- 8) API Gateway v2 (HTTP API) ----------
def create_http_api(lambda_arn):
    # Create API
    api = apigw.create_api(
        Name=API_NAME,
        ProtocolType="HTTP",
        Target=lambda_arn  # default stage/route proxy
    )
    api_id = api["ApiId"]
    # Grant API GW permission to invoke Lambda
    sid = f"apigw{SUFFIX}"
    apigw_arn = f"arn:aws:execute-api:{REGION}:{boto3.client('sts').get_caller_identity()['Account']}:{api_id}/*/*/*"
    try:
        lambda_client.add_permission(
            FunctionName=FUNC_NAME,
            StatementId=sid,
            Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=apigw_arn
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceConflictException":
            raise
    ok(f"Created HTTP API: {api_id}")
    # Default stage created; get endpoint
    api_desc = apigw.get_api(ApiId=api_id)
    return api_id, api_desc["ApiEndpoint"]

# ---------- 9) CloudWatch Alarm on Lambda Errors ----------
def create_lambda_alarm(function_name):
    alarm_name = f"{function_name}-Errors-Alarm"
    cloudwatch.put_metric_alarm(
        AlarmName=alarm_name,
        Namespace="AWS/Lambda",
        MetricName="Errors",
        Dimensions=[{"Name":"FunctionName", "Value":function_name}],
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="notBreaching",
        ActionsEnabled=False
    )
    ok(f"Created CloudWatch alarm: {alarm_name}")
    return alarm_name

# ---------- MAIN ----------
if __name__ == "__main__":
    info(f"Region: {REGION}")
    info(f"Stack: {STACK_NAME}")

    # 1) S3
    bucket = create_bucket(BUCKET_NAME)
    bucket_arn = f"arn:aws:s3:::{bucket}"

    # 2) DynamoDB
    table = create_table(TABLE_NAME)

    # 3) SNS Topic
    topic_arn = create_topic(TOPIC_NAME)
    warn("If you want email/SMS alerts, add a subscription to the SNS topic in AWS Console.")

    # 4) SQS DLQ
    dlq_url, dlq_arn = create_dlq(QUEUE_NAME)

    # 5) IAM Role
    role_arn = ensure_lambda_role(ROLE_NAME)

    # 6) Lambda
    func_name = create_lambda(role_arn, TABLE_NAME, topic_arn, dlq_arn)
    func_arn = lambda_client.get_function(FunctionName=func_name)["Configuration"]["FunctionArn"]

    # 7) Wire S3 -> Lambda
    allow_s3_invoke(bucket_arn)
    set_bucket_notification(bucket, func_arn)

    # 8) API Gateway v2 (single proxy integration to Lambda)
    api_id, api_endpoint = create_http_api(func_arn)

    # 9) CloudWatch Alarm
    alarm = create_lambda_alarm(func_name)

    print("\n--------------------------")
    print("🎉 CloudVision AI deployed")
    print("--------------------------")
    print(f"📦 S3 Bucket:            {bucket}")
    print(f"🧠 Rekognition:          (used by Lambda)")
    print(f"📊 DynamoDB Table:       {table}")
    print(f"🔔 SNS Topic:            {topic_arn}")
    print(f"📥 SQS DLQ:              {dlq_arn}")
    print(f"🧩 Lambda Function:      {func_name}")
    print(f"🌐 HTTP API Endpoint:    {api_endpoint}")
    print(f"📈 CloudWatch Log Group: {LOG_GROUP}")
    print(f"⏰ Alarm (Lambda Errors): {func_name}-Errors-Alarm")
    print("\nNext steps:")
    print(f"1) Upload an image:  aws s3 cp ./some-image.jpg s3://{bucket}/some-image.jpg")
    print(f"2) Get result via API:  curl \"{api_endpoint}/image?name=some-image.jpg\"")
    print("3) Or list recent items: curl \"" + api_endpoint + "/images\"")
    print("4) (Optional) Add email/SMS subscription to the SNS topic for moderation alerts.")
