package shyake

// Instance Descriptor limits of SPEC.md §4.1.10, §12.4 and §13.1.
const (
	MinEnvelopeSize = 65536
	MaxEnvelopeSize = 786432
	MinPowBits      = 16
	MaxPowBits      = 28

	MaxImplementationLen = 128
)

// Registration policies of SPEC.md §12.2.
const (
	RegistrationOpen   = "open"
	RegistrationInvite = "invite"
	RegistrationClosed = "closed"
)

// Federation policies of SPEC.md §12.3.
const (
	FederationOpen      = "open"
	FederationAllowlist = "allowlist"
	FederationOff       = "off"
)

// InstanceDescriptor is what an instance publishes about itself (SPEC.md
// §4.1.10, §9.5.1).
type InstanceDescriptor struct {
	Protocol        uint64
	Host            string
	Registration    string
	Federation      string
	MaxEnvelopeSize uint64
	PowBits         int
	Notify          bool
	Implementation  string
}

// Identity is the answer to GET accounts/<address> (SPEC.md §9.5.2). It is
// not trusted: Section 8 says how a client checks it.
type Identity struct {
	Address      Address
	IdentityKey  DSAPublicKey
	RecoveryKey  DSAPublicKey
	Endorsement  *Endorsement
	Replacements []*ReplacementStatement
	Links        []Link
	Instance     *InstanceDescriptor
}

// Fingerprint returns the fingerprint of the identity (SPEC.md §5.7).
func (id *Identity) Fingerprint() Fingerprint {
	return FingerprintOf(id.IdentityKey, id.RecoveryKey)
}

// ParseInstanceDescriptor parses the body of GET instance by the JSON rules
// of SPEC.md §9.1.
func ParseInstanceDescriptor(body []byte) (*InstanceDescriptor, error) {
	v, err := parseJSONObject(body)
	if err != nil {
		return nil, err
	}
	return instanceDescriptor(v)
}

func instanceDescriptor(v jsonValue) (*InstanceDescriptor, error) {
	d := &InstanceDescriptor{}
	var err error
	if d.Protocol, err = v.integer("protocol"); err != nil {
		return nil, err
	}
	if d.Protocol != 1 {
		return nil, malformed(ReasonDescriptorValue, "protocol")
	}
	if d.Host, err = v.str("host"); err != nil {
		return nil, err
	}
	if _, err := ParseHost(d.Host); err != nil {
		return nil, malformed(ReasonAddress, "host")
	}
	if d.Registration, err = v.str("registration"); err != nil {
		return nil, err
	}
	switch d.Registration {
	case RegistrationOpen, RegistrationInvite, RegistrationClosed:
	default:
		return nil, malformed(ReasonDescriptorValue, "registration")
	}
	if d.Federation, err = v.str("federation"); err != nil {
		return nil, err
	}
	switch d.Federation {
	case FederationOpen, FederationAllowlist, FederationOff:
	default:
		return nil, malformed(ReasonDescriptorValue, "federation")
	}
	if d.MaxEnvelopeSize, err = v.integer("max_envelope_size"); err != nil {
		return nil, err
	}
	if d.MaxEnvelopeSize < MinEnvelopeSize || d.MaxEnvelopeSize > MaxEnvelopeSize {
		return nil, malformed(ReasonDescriptorValue, "max_envelope_size")
	}
	bits, err := v.integer("pow_bits")
	if err != nil {
		return nil, err
	}
	if bits < MinPowBits || bits > MaxPowBits {
		return nil, malformed(ReasonDescriptorValue, "pow_bits")
	}
	d.PowBits = int(bits)
	if m, ok := v.member("notify"); ok {
		if m.kind != jsonBool {
			return nil, jsonError(ReasonJSONType, "notify")
		}
		d.Notify = m.text == "true"
	}
	if _, ok := v.member("implementation"); ok {
		if d.Implementation, err = v.str("implementation"); err != nil {
			return nil, err
		}
		if len(d.Implementation) > MaxImplementationLen {
			return nil, malformed(ReasonDescriptorValue, "implementation")
		}
	}
	return d, nil
}

// ParseIdentity parses the body of GET accounts/<address> by the JSON rules
// of SPEC.md §9.1. The endorsement and the statements decode strictly
// (SPEC.md §6.4, §6.8). The answer must be for the address asked for, and
// its instance for the host of that address. Links are parsed by the JSON
// rules only: CheckLink checks each one.
func ParseIdentity(body []byte, asked Address) (*Identity, error) {
	v, err := parseJSONObject(body)
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	a, err := v.str("address")
	if err != nil {
		return nil, err
	}
	if id.Address, err = ParseAddress(a); err != nil {
		return nil, malformed(ReasonAddress, "address")
	}
	if id.Address != asked {
		return nil, malformed(ReasonAddressMismatch, "address")
	}
	if id.IdentityKey, err = v.dsaKey("identity_key"); err != nil {
		return nil, err
	}
	if id.RecoveryKey, err = v.dsaKey("recovery_key"); err != nil {
		return nil, err
	}
	e, err := v.binary("endorsement")
	if err != nil {
		return nil, err
	}
	if id.Endorsement, err = ParseEndorsement(e); err != nil {
		return nil, err
	}
	list, err := v.requireKind("replacements", jsonArray)
	if err != nil {
		return nil, err
	}
	if len(list.array) > MaxStatements {
		return nil, malformed(ReasonListLength, "replacements")
	}
	id.Replacements = make([]*ReplacementStatement, 0, len(list.array))
	for _, item := range list.array {
		if item.kind != jsonString {
			return nil, jsonError(ReasonJSONType, "replacements")
		}
		b, err := DecodeBase64(item.text)
		if err != nil {
			return nil, jsonError(ReasonTextForm, "replacements")
		}
		st, err := ParseReplacementStatement(b)
		if err != nil {
			return nil, err
		}
		id.Replacements = append(id.Replacements, st)
	}
	if id.Links, err = linksFromJSON(v, "links"); err != nil {
		return nil, err
	}
	inst, err := v.requireKind("instance", jsonObject)
	if err != nil {
		return nil, err
	}
	if id.Instance, err = instanceDescriptor(inst); err != nil {
		return nil, err
	}
	if id.Instance.Host != id.Address.Host() {
		return nil, malformed(ReasonAddressMismatch, "instance.host")
	}
	return id, nil
}
