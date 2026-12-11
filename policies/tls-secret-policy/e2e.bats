#!/usr/bin/env bats

@test "accept a Secret that is not a TLS Secret" {
  run kwctl run annotated-policy.wasm \
    -r test_data/secret-opaque.json \
    --settings-path recommended-settings.yml

  # this prints the output when one the checks below fails
  echo "output = ${output}"

  [ "$status" -eq 0 ]
  [ $(expr "$output" : '.*"allowed":true.*') -ne 0 ]
}

@test "accept a TLS Secret with a leaf certificate followed by an intermediate" {
  run kwctl run annotated-policy.wasm \
    -r test_data/secret-tls-valid.json \
    --settings-path recommended-settings.yml

  echo "output = ${output}"

  [ "$status" -eq 0 ]
  [ $(expr "$output" : '.*"allowed":true.*') -ne 0 ]
}

@test "reject a TLS Secret with a malformed certificate" {
  run kwctl run annotated-policy.wasm \
    -r test_data/secret-tls-malformed.json \
    --settings-path recommended-settings.yml

  echo "output = ${output}"

  [ "$status" -eq 0 ]
  [ $(expr "$output" : '.*"allowed":false.*') -ne 0 ]
  [ $(expr "$output" : '.*tls.crt: cannot find a PEM block.*') -ne 0 ]
}

@test "reject settings without any allowed algorithm" {
  run kwctl run annotated-policy.wasm \
    -r test_data/secret-tls-valid.json \
    --settings-json '{}'

  echo "output = ${output}"

  [ "$status" -ne 0 ]
  [ $(expr "$output" : '.*allowedKeyAlgorithms must contain at least one algorithm.*') -ne 0 ]
}

@test "reject RSA keys allowed without a minimum size" {
  run kwctl run annotated-policy.wasm \
    -r test_data/secret-tls-valid.json \
    --settings-path test_data/settings-invalid.yml

  echo "output = ${output}"

  [ "$status" -ne 0 ]
  [ $(expr "$output" : '.*minimumRsaKeySize must be greater than 0.*') -ne 0 ]
}
