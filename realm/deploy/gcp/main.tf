# Guarded Kit realm on Google Cloud: Confidential Space on a C3 Intel TDX
# VM, Cloud KMS HSM key released only to the attested workload, Firestore
# for the rollback anchor. NOT APPLIED.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project
  region  = var.region
  zone    = "${var.region}-a"
}

resource "google_project_service" "apis" {
  for_each = toset([
    "compute.googleapis.com", "cloudkms.googleapis.com", "iam.googleapis.com",
    "iamcredentials.googleapis.com", "sts.googleapis.com", "confidentialcomputing.googleapis.com",
    "firestore.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "realm" {
  account_id   = "${var.name}-sa"
  display_name = "Guarded Kit realm workload"
}

resource "google_kms_key_ring" "realm" {
  name     = "${var.name}-ring"
  location = var.region
}

# HSM-protected key; the realm master secret is encrypted under it.
resource "google_kms_crypto_key" "realm" {
  name     = "master"
  key_ring = google_kms_key_ring.realm.id
  purpose  = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }
  lifecycle {
    prevent_destroy = true
  }
}

# Workload identity pool that trusts the Confidential Space attestation.
resource "google_iam_workload_identity_pool" "attested" {
  workload_identity_pool_id = "${var.name}-attested"
}

resource "google_iam_workload_identity_pool_provider" "attested" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.attested.workload_identity_pool_id
  workload_identity_pool_provider_id = "confidential-space"
  attribute_mapping = {
    "google.subject"    = "assertion.sub"
    "attribute.image"   = "assertion.submods.container.image_digest"
    "attribute.support" = "assertion.submods.confidential_space.support_attributes"
  }
  # Only a stable, production Confidential Space image running exactly the
  # released container digest passes.
  attribute_condition = <<-EOT
    assertion.swname == 'CONFIDENTIAL_SPACE' &&
    'STABLE' in assertion.submods.confidential_space.support_attributes &&
    assertion.submods.container.image_digest == '${var.image_digest}' &&
    '${google_service_account.realm.email}' in assertion.google_service_accounts
  EOT
  oidc {
    issuer_uri        = "https://confidentialcomputing.googleapis.com/"
    allowed_audiences = ["https://sts.googleapis.com"]
  }
}

resource "google_kms_crypto_key_iam_member" "decrypt" {
  crypto_key_id = google_kms_crypto_key.realm.id
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  member        = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.attested.name}/attribute.image/${var.image_digest}"
}

resource "google_project_iam_member" "cc_worker" {
  project = var.project
  role    = "roles/confidentialcomputing.workloadUser"
  member  = "serviceAccount:${google_service_account.realm.email}"
}

resource "google_project_iam_member" "log_writer" {
  project = var.project
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.realm.email}"
}

# Rollback anchor (R1): a Firestore document updated in transactions by
# the workload identity only. No scheduled backups or PITR on it.
resource "google_firestore_database" "anchor" {
  name                              = "${var.name}-anchor"
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_DISABLED"
  deletion_policy                   = "ABANDON"
}

resource "google_project_iam_member" "anchor" {
  project = var.project
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.realm.email}"
}

resource "google_compute_address" "realm" {
  name = "${var.name}-ip"
}

resource "google_compute_firewall" "https" {
  name          = "${var.name}-https"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
  target_tags   = [var.name]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

data "google_compute_image" "cs" {
  family  = "confidential-space"
  project = "confidential-space-images"
}

resource "google_compute_instance" "realm" {
  name         = "${var.name}-vm"
  machine_type = var.machine_type
  tags         = [var.name]

  confidential_instance_config {
    enable_confidential_compute = true
    confidential_instance_type  = "TDX"
  }
  scheduling {
    on_host_maintenance = "TERMINATE"
  }
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
  boot_disk {
    initialize_params {
      image = data.google_compute_image.cs.self_link
      size  = 20
      type  = "pd-balanced"
    }
  }
  network_interface {
    network = "default"
    access_config {
      nat_ip = google_compute_address.realm.address
    }
  }
  service_account {
    email  = google_service_account.realm.email
    scopes = ["cloud-platform"]
  }
  metadata = {
    tee-image-reference        = "${var.image_repo}@${var.image_digest}"
    tee-container-log-redirect = "true"
    tee-restart-policy         = "Always"
    tee-env-REALM_ID           = var.realm_id
    tee-env-REALM_LISTEN       = "0.0.0.0:443"
    tee-env-REALM_DATA_DIR     = "/data"
    tee-env-REALM_ANCHOR       = "file:/anchor/anchor"
  }
  depends_on = [google_project_service.apis]
}
