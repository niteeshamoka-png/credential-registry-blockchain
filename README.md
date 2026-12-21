Verifiable Academic Credential Registry

A decentralised application on the Ethereum Sepolia testnet in which a university issues academic credentials, can suspend or revoke them, and lets any employer verify them. Personal data never goes on-chain: the contract stores only a salted content hash (commitment) and a status.

Built for Woxsen University School of Business, MBA (Business Analytics), Blockchain and Cyber Security for Business Applications (BAN5210 / BA-MBA-602), Assignment Two (IE-2), CLO 2. Faculty: Prof. Gabriel Kabanda.

Student: Moka Niteesha
Roll number: 25WU0201168
How it works
Data	Where it lives
Name, roll number, degree, marks	Off-chain (can be corrected or erased)
Random 32-byte salt	Off-chain
Commitment = keccak256(salt + document bytes)	On-chain
Random credential ID, holder and issuer addresses, status, expiry	On-chain

A verifier receives the document and salt from the student, recomputes the commitment and calls verify(id, commitment).

Roles
Administrator: pauses and unpauses the contract, grants and revokes roles, and can revoke any credential.
Issuer: issues, suspends, reinstates, supersedes and revokes its own records only.
Holder (student): accepts or declines a credential issued to them.
Verifier: anyone, through a free read call.
Credential life cycle

None → Pending → Active ⇄ Suspended, with terminal states Declined, Revoked and Superseded. A terminal state can never be reused or revived. Expiry is checked inside verify and is not a stored state.

Repository layout
src/CredentialRegistry.sol        Smart contract (Solidity 0.8.26)
test/CredentialRegistry.t.sol     Foundry test suite (17 tests, threats T1-T7)
script/deploy-and-evidence.js     Deployment and evidence-logging script
docs/                             Architecture specification, figures, report
evidence/                         Sepolia transaction log, Slither and gas reports
foundry.toml                      Compiler settings (0.8.26, optimiser 200 runs, EVM cancun)
.env.example                      Environment variable template (no real keys)
Requirements
Foundry (forge, cast, anvil)
Node.js 18 or later
A Sepolia RPC URL and a test-only wallet funded with Sepolia ETH (about 0.02 ETH is moved to the temporary test wallets, so keep extra for gas)
Optional: Slither for static analysis
Setup
bash
git clone https://github.com/niteeshamoka-png/credential-registry-blockchain.git
cd credential-registry-blockchain

# Solidity dependencies (skip if the lib/ folder is already present)
forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts@v5.0.2

# JavaScript dependencies (ethers 6.13.4)
npm install

forge build
Run the tests
bash
forge test                 # 17 tests
forge coverage             # coverage for CredentialRegistry.sol
forge test --gas-report    # gas per function
slither .                  # static analysis
Local results
Measure	Result
Tests	17 passed, 0 failed
Line coverage	100% (55/55)
Statement coverage	98.44% (63/64)
Branch coverage	91.67% (11/12)
Function coverage	100% (16/16)

Coverage applies to CredentialRegistry.sol only, not to the OpenZeppelin code.

Threat model and tests
ID	Threat	Mitigation	Test
T1	Outsider issues a fake credential	Issuer role check	test_T1_UnauthorisedIssue
T2	Existing ID is overwritten	ID must have status None	test_T2_DuplicateId
T3	Impostor accepts or declines	Caller must be the holder	test_T3_ImpostorAcceptDecline
T4	One issuer alters another's record	Issuer-of-record check	test_T4_CrossIssuer
T5	Revoked credential is revived	State guards and terminal states	test_T5_NoResurrection
T6	Student edits the document	Commitment comparison	test_T6_ForgedDocument
T7	Issuer key is stolen	Pause, remove role, admin revoke	test_T7_CompromisedIssuer, test_T7_OnlyAdminPauses
Deploy to Sepolia

Never commit private keys. Copy .env.example to .env, fill it in, and make sure .env is listed in .gitignore. Use a wallet that holds test ETH only.

bash
export RPC_URL=<your Sepolia RPC address>
export ADMIN_PRIVATE_KEY=<test wallet key; never commit it>
node script/deploy-and-evidence.js

The script deploys the contract, creates two issuer wallets, one student wallet and one attacker wallet, runs the full workflow (including deliberate failures) and writes evidence-11155111.csv.

Verify the source on Etherscan
bash
forge verify-contract <ADDRESS> src/CredentialRegistry.sol:CredentialRegistry \
  --chain sepolia --etherscan-api-key $ETHERSCAN_API_KEY \
  --constructor-args $(cast abi-encode "constructor(address)" <ADMIN_ADDRESS>)
Sepolia deployment
Item	Value
Network	Sepolia (chain ID 11155111)
Contract address	[paste after deployment]
Deployment transaction	[paste after deployment]
Verified source	[paste explorer link]
Transaction log	evidence/evidence-11155111.csv
Design decisions
Immutable contract: no proxy, so rules cannot be silently changed. If a defect is found, the administrator pauses the contract and the institution deploys a new version.
Pause scope: pause blocks issue, accept, reinstate and supersede. Suspend, revoke and decline stay available because they are protective.
Storage packing: holder (160 bits), expiry (64 bits) and status (8 bits) share one slot, cutting issue gas by about 19.9% (120,472 to 96,527).
Privacy: corrections use supersede with a fresh commitment. Erasure means deleting the off-chain document and salt.
Limitations
The prototype uses a single administrator wallet. A multi-signature wallet is proposed for production but not tested.
A look-alike contract deployed by a fraudster could return valid for a forged degree, so employers must get the official contract address from the university.
Whether deleting the salt satisfies the Digital Personal Data Protection Act, 2023 needs legal advice.
Local Anvil results are a rehearsal only. Sepolia evidence is in the table above.
AI use and attribution

Generative AI (Claude, by Anthropic) was used to draft the report, contract, tests and deployment script, with the faculty member's permission.

External components:

OpenZeppelin Contracts 5.0.2 (AccessControl, Pausable), MIT licence
Foundry and forge-std (testing)
ethers 6.13.4 (deployment)
Slither (static analysis)
Graphviz and Matplotlib (figures)
Licence

MIT (add a LICENSE file if you want to publish under this licence).
