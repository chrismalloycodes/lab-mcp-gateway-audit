# Sanitized Terraform snippet — Green Monkey Town (reference only, do not apply)
variable "mcp_dcr_registration_key" {
  type    = string
  default = "" # GAP: empty default permits open DCR if unset
}

output "gateway_mode" {
  value = "http_path_only"
}
