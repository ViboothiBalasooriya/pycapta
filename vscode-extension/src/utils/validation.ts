import * as crypto from 'crypto';

const PACKAGE_NAME_PATTERN = /^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const MAX_PACKAGE_NAME_LENGTH = 214;

/**
 * Validate a candidate PyPI package name for VS Code InputBox.
 * Returns an error message when invalid, or undefined when valid.
 */
export function validatePackageName(rawName: string): string | undefined {
  const trimmed = rawName.trim();
  if (!trimmed) {
    return 'Package name must not be empty.';
  }
  if (trimmed.length > MAX_PACKAGE_NAME_LENGTH) {
    return `Package name must not exceed ${MAX_PACKAGE_NAME_LENGTH} characters.`;
  }
  if (!PACKAGE_NAME_PATTERN.test(trimmed)) {
    return 'Invalid package name. Use only letters, numbers, ".", "_", or "-" without spaces or flags.';
  }
  return undefined;
}

/**
 * Generate a cryptographic nonce for Webview Content Security Policy headers.
 */
export function createNonce(): string {
  return crypto.randomBytes(16).toString('base64');
}
