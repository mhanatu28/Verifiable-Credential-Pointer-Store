# 🆔 Verifiable Credential Pointer Store

A Clarity smart contract for storing and verifying decentralized identifiers (DIDs) and credential pointers on the Stacks blockchain, enabling employers and educators to verify credentials with cryptographic proof.

## 🚀 Features

- **DID Management** 📋 - Register, update, and deactivate decentralized identifiers
- **Credential Storage** 🏆 - Store pointers to verifiable credentials with metadata
- **Verifier Authorization** ✅ - Grant/revoke permissions for credential verification
- **Verification Logging** 📊 - Track all verification attempts with timestamps
- **Expiry Management** ⏰ - Automatic validation of credential expiration dates
- **Revocation Support** ❌ - Credential holders can revoke their credentials

## 📁 Project Structure

```
contracts/
├── Verifiable-Credential-Pointer-Store.clar  # Main smart contract
tests/
├── Verifiable-Credential-Pointer-Store_test.ts
```

## 🔧 Usage

### Register a DID

```clarity
(contract-call? .Verifiable-Credential-Pointer-Store register-did "did:example:123...")
```

### Store a Credential Pointer

```clarity
(contract-call? .Verifiable-Credential-Pointer-Store store-credential-pointer
  "degree-2023-cs"                    ;; credential-id
  'ST1ISSUER...                       ;; issuer principal
  "sha256:abc123..."                  ;; schema-hash
  u1640995200                         ;; issuance-date (timestamp)
  (some u1735689600)                  ;; expiry-date (optional)
  "EdDSA-2020"                        ;; verification-method
  "{\"type\": \"degree\", \"major\": \"Computer Science\"}"  ;; metadata
)
```

### Grant Verifier Permission

```clarity
(contract-call? .Verifiable-Credential-Pointer-Store grant-verifier-permission
  'ST1VERIFIER...                     ;; verifier principal
  (list "education" "employment")     ;; permissions
)
```

### Verify a Credential

```clarity
(contract-call? .Verifiable-Credential-Pointer-Store verify-credential
  'ST1HOLDER...                       ;; holder principal
  "degree-2023-cs"                    ;; credential-id
)
```

## 📖 Read-Only Functions

| Function | Description |
|----------|-------------|
| `get-did` | Retrieve DID information for a holder |
| `get-credential-pointer` | Get credential details by holder and ID |
| `get-verifier-permissions` | Check verifier authorization status |
| `get-verification-log` | Retrieve verification attempt records |

## 🔒 Error Codes

- `u100` - Not authorized
- `u101` - Already exists
- `u102` - Not found
- `u103` - Invalid DID
- `u104` - Invalid credential
- `u105` - Expired

## 🏃‍♂️ Development

### Prerequisites

- [Clarinet](https://docs.hiro.so/clarinet) installed
- Node.js for testing

### Running Tests

```bash
clarinet test
```

### Deploying

```bash
clarinet deploy --testnet
```

## 🤝 Use Cases

- **🎓 Educational Institutions**: Issue and verify academic credentials
- **🏢 Employers**: Verify job applicant credentials
- **🏥 Healthcare**: Verify professional certifications
- **🔐 Identity Providers**: Manage decentralized identity verification

## 📄 License

MIT License - see LICENSE file for details.

## 🛠️ Built With

- **Clarity** - Smart contract language for Stacks
- **Clarinet** - Development toolchain
- **Stacks Blockchain** - Layer-1 blockchain with Bitcoin finality
