---
name: web3-smart-contracts
description: Review of web3 features in a web app, namely wallet and NFT endpoints, the smart contracts behind them, and how the server trusts wallet addresses, signatures and transaction data
---

# Web3 and Smart Contracts

Load this skill when the endpoint inventory shows wallet, NFT, token or contract paths (for example `/web3`, `/nft`, `/wallet`, `/mint`), or the source contains contracts (`.sol`, ABIs, deployment scripts) or a web3 client library. The class is non-core: a hunter takes it when such surface exists.

## Method

Most of it is a source review and needs no chain access. Do that first and file what holds. Run live checks only when the operator gave you a testnet RPC endpoint and test funds; never touch a mainnet.

1. **Inventory.** List every contract, its deployed address and network, the ABI the client uses, and every server route or client call that reaches it.
2. **Contract access control.** For each state-changing function: who may call it? Check owner-only and role checks, constructors and initializers that can be called twice, minting and burning, withdraw and transfer paths, upgrade and pause functions, and `tx.origin` used for authorization.
3. **Contract logic.** Look for an external call made before state is updated (reentrancy), arithmetic without overflow checks on old compiler versions, balance checks that can be raced, unbounded loops, price or randomness taken from manipulable on-chain values, and signature schemes without a nonce, chain id or domain (replay).
4. **How the server trusts chain data.** A route that unlocks something because the client says a transaction happened, a wallet address was verified, or an NFT is owned is only as strong as its check. Confirm the server verifies the transaction or signature itself, binds it to the logged-in user, and rejects a reused hash or signature.
5. **Secret handling.** A route that accepts a private key or seed phrase from the client, logs it, or stores it, is a finding on its own. Keys, mnemonics and paid RPC endpoint URLs found in source or configuration are handled under information disclosure.
6. **Impact.** State the asset at risk (tokens, an NFT, a wallet balance, an unlock) and whether the attacker needs funds, a wallet or a victim's action.

## Ruling it out

When there is no RPC or funds, record the live test `blocked` with what you saw and still file the static findings. `not_applicable` is right only when the app has no web3 feature at all.
