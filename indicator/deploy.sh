#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
region=us-east-2
account=$(aws sts get-caller-identity --profile ioc --region "$region" --query Account --output text)
registry="$account.dkr.ecr.$region.amazonaws.com"
repository="$registry/indicator"

promote_current() {
    local digest="$1" current manifest
    current=$(aws ecr list-images --profile ioc --region "$region" --repository-name indicator \
        --filter tagStatus=TAGGED --query "imageIds[?imageTag=='current'].imageDigest | [0]" --output text)
    if [ "$current" != "$digest" ]; then
        manifest=$(aws ecr batch-get-image --profile ioc --region "$region" \
            --repository-name indicator --image-ids "imageDigest=$digest" \
            --query 'images[0].imageManifest' --output text)
        aws ecr put-image --profile ioc --region "$region" --repository-name indicator \
            --image-tag current --image-manifest "$manifest" > /dev/null
    fi
}

function_name=$(aws lambda list-functions --profile ioc --region "$region" \
    --query "Functions[?FunctionName=='indicator'].FunctionName | [0]" --output text)
if [ "$function_name" = "indicator" ]; then
    deployed=$(aws lambda get-function --profile ioc --region "$region" \
        --function-name indicator --query Code.ResolvedImageUri --output text)
    case "$deployed" in
        "$repository"@sha256:*) promote_current "${deployed##*@}" ;;
        *) echo "The existing indicator function does not use this repository: $deployed" >&2; exit 1 ;;
    esac
fi

docker build --platform linux/amd64 --provenance=false --pull -t "$repository:candidate" indicator
docker_config=$(mktemp -d)
trap 'rm -f "$docker_config/config.json"; rmdir "$docker_config"' EXIT
export DOCKER_CONFIG="$docker_config"

aws ecr get-login-password --profile ioc --region "$region" |
    docker login --username AWS --password-stdin "$registry"
docker push "$repository:candidate"
digest=$(aws ecr describe-images --profile ioc --region "$region" \
    --repository-name indicator --image-ids imageTag=candidate \
    --query 'imageDetails[0].imageDigest' --output text)

cdk deploy IndicatorStack --exclusively --profile ioc --require-approval never \
    --parameters "IndicatorStack:ImageUri=$repository@$digest"

promote_current "$digest"
failures=$(aws ecr batch-delete-image --profile ioc --region "$region" \
    --repository-name indicator --image-ids imageTag=candidate --query failures --output json)
if [ "$failures" != "[]" ]; then
    echo "Failed to remove candidate tag: $failures" >&2
    exit 1
fi
