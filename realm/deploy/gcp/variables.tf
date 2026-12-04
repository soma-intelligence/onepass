variable "project" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "name" {
  type    = string
  default = "realm-gcp"
}

variable "machine_type" {
  description = "Smallest C3 size that supports Intel TDX."
  type        = string
  default     = "c3-standard-4"
}

variable "image_repo" {
  type = string
}

variable "image_digest" {
  description = "sha256:... of the released container."
  type        = string
}

variable "realm_id" {
  type = string
}

output "public_ip" {
  value = google_compute_address.realm.address
}
