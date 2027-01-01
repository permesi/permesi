# OpenBao Agent keeps the upstream stanza name for the server connection.
vault {
  address = "https://openbao.example.invalid:8200"
  ca_cert = "/etc/permesi/bootstrap/ca_cert.pem"
  # No client_cert here: it belongs to the Agent's login below, not to requests of the service.
}

auto_auth {
  method "cert" {
    mount_path = "auth/cert"
    # While OpenBao is down or sealed, try again at least this often. The default is 5 minutes.
    max_backoff = "30s"
    config = {
      name        = "permesi-agent"
      ca_cert     = "/etc/permesi/bootstrap/ca_cert.pem"
      client_cert = "/etc/permesi/bootstrap/cert_file.pem"
      client_key  = "/etc/permesi/bootstrap/key_file.pem"
      reload      = true
    }
  }
}

api_proxy {
  use_auto_auth_token = true
}

listener "unix" {
  address      = "/run/permesi/agent.sock"
  # The Agent keeps ownership and shares the socket with the service's group.
  # OpenBao applies socket_mode only when both socket_user and socket_group are
  # set, and an unprivileged Agent can only assign its own user and a group it
  # belongs to (the unit below runs it with Group=permesi).
  socket_mode  = "0660"
  socket_user  = "openbao-agent-permesi"
  socket_group = "permesi"

  tls_disable = true
}

template {
  destination = "/run/permesi/tls.bundle.pem"
  # Note: set to 0640 or 0600 to protect the private key.
  perms = "0640"
  contents = <<EOH
{{- with secret "pki-int/issue/permesi-runtime" "ttl=24h" "common_name=auth.permesi.localhost" -}}
{{ .Data.private_key }}
{{ .Data.certificate }}
{{- range .Data.ca_chain }}
{{ . }}
{{- end }}
{{- end -}}
EOH
}
