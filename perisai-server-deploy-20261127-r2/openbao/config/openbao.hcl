ui           = false
api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "perisai-ca-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

audit "file" "audit-file" {
  description = "Audit OpenBao Perisai"
  options {
    file_path = "/openbao/logs/audit.log"
    format    = "json"
  }
}