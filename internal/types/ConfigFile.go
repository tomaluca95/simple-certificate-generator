package types

type ConfigFileType struct {
	Certificates []CertConfig `yaml:"certificates"`
}

type CertKind string

const (
	CertKindCA   CertKind = "CA"
	CertKindLeaf CertKind = "LEAF"
)

type CertConfig struct {
	Kind    CertKind           `yaml:"kind"`
	Issuer  *IssuerRef         `yaml:"issuer,omitempty"`
	Options CertificateOptions `yaml:"options"`
}

type IssuerRef struct {
	PrivateKeyFilename   string `yaml:"private_key_filename"`
	CertificateFilename string `yaml:"certificate_filename"`
}

type CertificateOptions struct {
	PrivateKeyFilename   string    `yaml:"private_key_filename"`
	CertificateFilename  string    `yaml:"certificate_filename"`
	CRLFilename          string    `yaml:"crl_filename,omitempty"`
	SerialNumber         int64     `yaml:"serial_number"`
	Subject              Subject   `yaml:"subject"`
	Validity             Validity  `yaml:"validity"`
	KeyConfig            KeyConfig `yaml:"key_config"`
	CRLTTL               string    `yaml:"crl_ttl,omitempty"`

	DNSSANs   []string `yaml:"dns_sans,omitempty"`
	IPSANs    []string `yaml:"ip_sans,omitempty"`
	EmailSANs []string `yaml:"email_sans,omitempty"`
	URISANs   []string `yaml:"uri_sans,omitempty"`

	PermittedDNSDomainsCritical bool     `yaml:"permitted_dns_domains_critical,omitempty"`
	PermittedDNSDomains        []string `yaml:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains         []string `yaml:"excluded_dns_domains,omitempty"`
	PermittedIPRanges          []string `yaml:"permitted_ip_ranges,omitempty"`
	ExcludedIPRanges           []string `yaml:"excluded_ip_ranges,omitempty"`
	PermittedEmailAddresses    []string `yaml:"permitted_email_addresses,omitempty"`
	ExcludedEmailAddresses     []string `yaml:"excluded_email_addresses,omitempty"`
	PermittedURIDomains        []string `yaml:"permitted_uri_domains,omitempty"`
	ExcludedURIDomains         []string `yaml:"excluded_uri_domains,omitempty"`

	RevokedSerials []int64 `yaml:"revoked_serials,omitempty"`
}

type Subject struct {
	CommonName         string   `yaml:"common_name"`
	Country            []string `yaml:"country,omitempty"`
	Organization       []string `yaml:"organization,omitempty"`
	OrganizationalUnit []string `yaml:"organizational_unit,omitempty"`
	Locality           []string `yaml:"locality,omitempty"`
	Province           []string `yaml:"province,omitempty"`
	StreetAddress      []string `yaml:"street_address,omitempty"`
	PostalCode         []string `yaml:"postal_code,omitempty"`
}

type Validity struct {
	Years  int `yaml:"years"`
	Months int `yaml:"months"`
	Days   int `yaml:"days"`
}

type KeyConfig struct {
	Type   string        `yaml:"type"`
	Config KeyConfigData `yaml:"config"`
}

type KeyConfigData struct {
	Size  int    `yaml:"size,omitempty"`
	Curve string `yaml:"curve,omitempty"`
}
