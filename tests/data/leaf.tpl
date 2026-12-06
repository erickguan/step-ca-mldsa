{
  "subject": {{ toJson .Subject }},
  "sans": {{ toJson .SANs }},
  {{ if not (typeIs "*mldsa.PublicKey" .Insecure.CR.PublicKey) }}
  {{ fail "ML-DSA-87 leaf keys are required" }}
  {{ else if ne .Insecure.CR.PublicKey.Parameters.String "ML-DSA-87" }}
  {{ fail "ML-DSA-87 leaf keys are required" }}
  {{ end }}
  "basicConstraints": {"isCA": false},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["serverAuth", "clientAuth"]
}
