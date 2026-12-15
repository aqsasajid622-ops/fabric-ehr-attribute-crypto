/*
 * Public surface of the EHR cryptography library.
 *
 * The three schemes from the design are implemented here in pure JavaScript over
 * BLS12-381 and 2048-bit Paillier. The reference work used OpenABE (C++) and Hyperledger
 * Ursa (Rust); neither has a usable Node.js binding, so the schemes themselves were
 * rebuilt rather than wrapped. See the README for what that does and does not change.
 */

export * as absa from './src/absa.js';
export * as maabe from './src/maabe.js';
export * as paillier from './src/paillier.js';
export * as hybrid from './src/hybrid.js';
export * as policy from './src/policy.js';
export * as bls from './src/bls.js';

export { PolicyNotSatisfiedError } from './src/maabe.js';
export { authorityOf, policyAttributes, parsePolicy, toLSSS } from './src/policy.js';
