# Example: install the chart into an existing Kubernetes cluster with Terraform.
# Not validated in this repository (no Terraform or cluster was available): treat it as a
# starting point, run `terraform validate` and `helm lint deploy/helm/idp` before use.
terraform {
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "~> 2.30" }
    helm       = { source = "hashicorp/helm", version = "~> 2.13" }
  }
}

variable "issuer" { type = string }
variable "image_tag" { type = string }
variable "master_key" {
  type      = string
  sensitive = true
}
variable "database_url" {
  type      = string
  sensitive = true
}
variable "redis_url" {
  type      = string
  sensitive = true
}

provider "kubernetes" { config_path = "~/.kube/config" }
provider "helm" {
  kubernetes { config_path = "~/.kube/config" }
}

resource "kubernetes_namespace" "idp" {
  metadata { name = "idp" }
}

# Secrets stay out of the chart values. Prefer an external secret operator in real use.
resource "kubernetes_secret" "idp" {
  metadata {
    name      = "idp-secrets"
    namespace = kubernetes_namespace.idp.metadata[0].name
  }
  data = {
    IDP_MASTER_KEY   = var.master_key
    IDP_DATABASE_URL = var.database_url
    IDP_REDIS_URL    = var.redis_url
  }
}

resource "helm_release" "idp" {
  name      = "idp"
  namespace = kubernetes_namespace.idp.metadata[0].name
  chart     = "${path.module}/../helm/idp"

  set {
    name  = "issuer"
    value = var.issuer
  }
  set {
    name  = "image.tag"
    value = var.image_tag
  }
  set {
    name  = "existingSecret"
    value = kubernetes_secret.idp.metadata[0].name
  }
  depends_on = [kubernetes_secret.idp]
}
