resource "aws_s3_bucket" "public_data" {
  bucket = "secdevbot-test-public-bucket"
}

resource "aws_s3_bucket_acl" "public_data_acl" {
  bucket = aws_s3_bucket.public_data.id
  acl    = "public-read"
}
