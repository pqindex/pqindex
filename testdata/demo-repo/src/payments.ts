import { generateKeyPairSync, createECDH } from 'node:crypto';

// Card-vault envelope keys.
export function newVaultKeys() {
  return generateKeyPairSync('rsa', { modulusLength: 3072 });
}

export function sessionSecret(peerPublicKey: Buffer) {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}
