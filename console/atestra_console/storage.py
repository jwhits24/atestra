"""Where the console reads machine backups and keeps its own records: your own bucket or folder.

The console is stateless. Machine backups are read from `<backup prefix>`; the console's own records
(published policies, approved gateway keys, admin activity) are written create-only under
`<console prefix>`, so with S3 Object Lock or an Azure/GCS retention policy they can't be rewritten.
Cloud SDKs are imported only for the backend in use and pick up the workload identity of the
container (ECS task role, GCP service account, Azure managed identity): no keys in config."""
import os
from pathlib import Path


class Exists(Exception):
    """Raised by put() when the object is already there: console records are never overwritten."""


class FolderStore:
    def __init__(self, root):
        self.root = Path(root).resolve()

    def _path(self, key):
        p = (self.root / key).resolve()
        if self.root != p and self.root not in p.parents: raise ValueError('key escapes the storage folder')
        return p

    def list(self, prefix):
        base = self._path(prefix) if prefix else self.root
        start = base if base.is_dir() else base.parent
        for p in sorted(start.rglob('*')) if start.exists() else []:
            if p.is_file():
                key = p.relative_to(self.root).as_posix()
                if key.startswith(prefix): yield key, p.stat().st_size
    def get(self, key): return self._path(key).read_bytes()

    def put(self, key, data, content_type='application/json'):
        p = self._path(key); p.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(p, 'xb') as f: f.write(data)
        except FileExistsError:
            raise Exists(key)

    def describe(self): return f'folder {self.root}'


class S3Store:
    """Amazon S3 or any S3-compatible service (set ATESTRA_S3_ENDPOINT for MinIO, R2 and others)."""
    def __init__(self, bucket, region=None, endpoint=None):
        import boto3
        self.bucket = bucket
        self.s3 = boto3.client('s3', region_name=region or None, endpoint_url=endpoint or None)

    def list(self, prefix):
        for page in self.s3.get_paginator('list_objects_v2').paginate(Bucket=self.bucket, Prefix=prefix):
            for o in page.get('Contents', []): yield o['Key'], o['Size']

    def get(self, key): return self.s3.get_object(Bucket=self.bucket, Key=key)['Body'].read()

    def put(self, key, data, content_type='application/json'):
        from botocore.exceptions import ClientError
        try:
            self.s3.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type, IfNoneMatch='*')
        except ClientError as e:
            if e.response.get('Error', {}).get('Code') in ('PreconditionFailed', 'ConditionalRequestConflict'): raise Exists(key)
            raise

    def describe(self): return f's3://{self.bucket}'


class GCSStore:
    def __init__(self, bucket):
        from google.cloud import storage
        self.bucket = storage.Client().bucket(bucket)

    def list(self, prefix):
        for b in self.bucket.client.list_blobs(self.bucket, prefix=prefix): yield b.name, b.size
    def get(self, key): return self.bucket.blob(key).download_as_bytes()

    def put(self, key, data, content_type='application/json'):
        from google.api_core.exceptions import PreconditionFailed
        try:
            self.bucket.blob(key).upload_from_string(data, content_type=content_type, if_generation_match=0)
        except PreconditionFailed:
            raise Exists(key)

    def describe(self): return f'gs://{self.bucket.name}'


class AzureBlobStore:
    """container_url: https://ACCOUNT.blob.core.windows.net/CONTAINER"""
    def __init__(self, container_url):
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import ContainerClient
        self.url = container_url
        self.c = ContainerClient.from_container_url(container_url, credential=DefaultAzureCredential())

    def list(self, prefix):
        for b in self.c.list_blobs(name_starts_with=prefix): yield b.name, b.size
    def get(self, key): return self.c.download_blob(key).readall()

    def put(self, key, data, content_type='application/json'):
        from azure.core.exceptions import ResourceExistsError
        from azure.storage.blob import ContentSettings
        try:
            self.c.upload_blob(key, data, overwrite=False, content_settings=ContentSettings(content_type=content_type))
        except ResourceExistsError:
            raise Exists(key)

    def describe(self): return self.url


def from_env(env=os.environ):
    kind = env.get('ATESTRA_STORAGE', 'folder')
    if kind == 'folder': return FolderStore(env.get('ATESTRA_STORAGE_PATH', '/data'))
    if kind == 's3': return S3Store(env['ATESTRA_BUCKET'], env.get('ATESTRA_S3_REGION') or env.get('AWS_REGION'), env.get('ATESTRA_S3_ENDPOINT'))
    if kind == 'gcs': return GCSStore(env['ATESTRA_BUCKET'])
    if kind == 'azure_blob': return AzureBlobStore(env['ATESTRA_AZURE_CONTAINER_URL'])
    raise ValueError(f'ATESTRA_STORAGE must be folder, s3, gcs or azure_blob, not {kind!r}')
