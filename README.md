# Simple Certificate Generator

This tool is a simple certificate generator designed for CLI execution.

It is primarily intended to establish a basic PKI system with minimal requirements, such as enabling TLS for testing or internal cluster communication.

## Build executable

```bash
go build
```

## Update `config.yml`

```yaml

certificates:
-   kind: CA
    options:
        private_key_filename: /srv/my_ca_1/priv.pem
        certificate_filename: /srv/my_ca_1/ca.pem
        crl_filename: /srv/my_ca_1/crl.pem
        serial_number: 1
        subject:
            common_name: My CA 1
            country:
                - IT
            organization:
                - ACME Corp
            organizational_unit:
                - PKI
            locality: []
            province: []
            street_address: []
            postal_code: []
        validity:
            years: 1
            months: 1
            days: 10
        key_config:
            type: rsa
            config:
                size: 4096
        crl_ttl: 876000h
        permitted_dns_domains_critical: true
        permitted_dns_domains: []
        excluded_dns_domains: []
        permitted_ip_ranges:
            - 192.168.0.0/16
            - 10.0.0.0/8
        excluded_ip_ranges: []
        permitted_email_addresses: []
        excluded_email_addresses: []
        permitted_uri_domains: []
        excluded_uri_domains: []

        revoked_serials:
        - 5
        - 6
        - 7

-   kind: LEAF
    issuer:
        private_key_filename: /srv/my_ca_1/priv.pem
        certificate_filename: /srv/my_ca_1/ca.pem
    options:
        private_key_filename: /srv/my_ca_1/leaf/host1.example.com.priv.pem
        certificate_filename: /srv/my_ca_1/leaf/host1.example.com.crt.pem
        serial_number: 2
        subject:
            common_name: host1.example.com
        key_config:
            type: rsa
            config:
                size: 4096

-   kind: LEAF
    options:
        private_key_filename: /srv/self-signed/host2.example.com.priv.pem
        certificate_filename: /srv/self-signed/host2.example.com.crt.pem
        serial_number: 3
        subject:
            common_name: host2.example.com
        key_config:
            type: rsa
            config:
                size: 4096

```

## Generate certificates

*all the patsh are relative to the config file*

### Existing directory structure

```bash
./simple-certificate-generator config.yaml

```
### Make directory structure

```bash
./simple-certificate-generator --make-dirs config.yaml
```