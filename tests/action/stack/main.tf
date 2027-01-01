# Planned by the action job in .github/workflows/test.yml. Nothing here
# reaches AWS: the keys are made up and the provider's checks are off.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

variable "name" {
  type = string
}

# A module outside this directory.
module "queue" {
  source = "../modules/queue"
  name   = var.name
}

# What a provider or a data source could see while it runs: this fails the
# plan if the job's OIDC variables, a registry token, the workspace or the
# credentials in .git can be read.
data "external" "probe" {
  program = ["/bin/bash", "${path.module}/probe.sh"]

  lifecycle {
    postcondition {
      condition     = self.result.leaks == ""
      error_message = "Terraform can see: ${self.result.leaks}"
    }
  }
}
