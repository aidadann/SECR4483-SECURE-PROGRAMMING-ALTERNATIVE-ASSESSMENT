<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../crypto_vault.php';

class SecurityTest extends TestCase
{
    private $secretKey;

    protected function setUp(): void
    {
        // Setup the environment as if .env was loaded
        $env_key = getenv('APP_SECRET_KEY') ?: 'MedVaultKey123!';
        $this->secretKey = hash('sha256', $env_key, true);
    }

    public function testUntamperedCryptographicLifecycle()
    {
        $payload = "DIAGNOSIS: Stage-2 Carcinoma";
        
        // 1. Encrypt using our vault logic
        $serialized = encrypt_vault_payload($payload, $this->secretKey);
        $this->assertNotEmpty($serialized);
        
        // 2. Decrypt using our vault logic
        $decrypted = decrypt_vault_payload($serialized, $this->secretKey);
        
        // 3. Assert Integrity
        $this->assertEquals($payload, $decrypted, "The decrypted data must exactly match the original payload.");
    }

    public function testTamperedCiphertextThrowsAEADException()
    {
        $payload = "DIAGNOSIS: Tamper Test";
        $serialized = encrypt_vault_payload($payload, $this->secretKey);
        
        // Tamper with the ciphertext by manipulating the base64 string
        // We decode, flip a bit, and re-encode to simulate an attacker modifying the database
        $decoded = base64_decode($serialized);
        
        // Flip the last bit of the ciphertext
        $lastCharIndex = strlen($decoded) - 1;
        $decoded[$lastCharIndex] = chr(ord($decoded[$lastCharIndex]) ^ 1);
        
        $tampered_serialized = base64_encode($decoded);
        
        // We expect the AEAD trap to catch this and throw an Exception
        // This validates that our runtime boundaries prevent full interpreter crashes.
        $this->expectException(Exception::class);
        $this->expectExceptionMessage("AEAD Authentication Exception: Payload integrity tampered.");
        
        // This should trigger the exception
        decrypt_vault_payload($tampered_serialized, $this->secretKey);
    }

    public function testArgon2idHashIntegrity()
    {
        $password = "test";
        
        // Simulate the password hashing mechanism deployed in auth.php
        $hash = password_hash($password, PASSWORD_ARGON2ID);
        
        // Assert that password_verify correctly matches the hash
        $this->assertTrue(password_verify($password, $hash), "Argon2id verification should succeed for valid credentials.");
        
        // Assert that an incorrect password fails
        $this->assertFalse(password_verify("wrongpassword", $hash), "Argon2id verification should fail for invalid credentials.");
    }
}
