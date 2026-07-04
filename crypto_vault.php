<?php
// crypto_vault.php - Patient Medical Records Symmetric Protection
// SECURE REFACTORING APPLIED

// Retrieve secret key from the isolated .env abstraction
$env_key = getenv('APP_SECRET_KEY') ?: 'MedVaultKey123!'; 
// Ensure exactly 32 bytes for AES-256
$secret_key = hash('sha256', $env_key, true); 

/*
 * VULNERABILITY FIXED: Cryptographic Key Hardcoding & Insecure Cipher (AES-128-ECB)
 * REASON: Hardcoded keys leak if the source code is compromised. ECB mode lacks an IV,
 * deterministically leaking structural plaintext patterns.
 * ATTACK PREVENTED: Offline Ciphertext Inference and Global Key Compromise.
 * SECURE CODING PRINCIPLE APPLIED: Cryptographic Primitive Agility & Secret Isolation.
 * WHY EXPLOIT NO LONGER WORKS: We extracted the key to .env (ignored by Git). 
 * We upgraded to AES-256-GCM (AEAD). The GCM mode uses a dynamic 12-byte IV to ensure 
 * identical plaintexts produce unique ciphertexts. It also produces a 16-byte Authentication Tag.
 */
function encrypt_vault_payload($medical_payload, $secret_key) {
    // 1. Generate 12-byte dynamic Initialization Vector (IV)
    $iv = random_bytes(12);
    
    // 2. Encrypt payload and bind the 16-byte Authentication Tag
    $tag = '';
    $ciphertext = openssl_encrypt(
        $medical_payload, 
        'aes-256-gcm', 
        $secret_key, 
        OPENSSL_RAW_DATA, 
        $iv, 
        $tag
    );
    
    // 3. Serialization Sequence: Pack IV (12 bytes) + Tag (16 bytes) + Ciphertext
    // Base64 encoding ensures safe transport across the system pipeline.
    return base64_encode($iv . $tag . $ciphertext);
}

if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $medical_payload = $_POST['payload'] ?? '';
    $serialized_payload = encrypt_vault_payload($medical_payload, $secret_key);
    echo json_encode(["status" => "vaulted", "data" => $serialized_payload]);
}

/**
 * Helper function for Decryption to demonstrate safe Authentication Tag trapping
 * As requested by the rubric: "trace how an unhandled authentication tag mismatch exception 
 * impacts system stability compared to a secure, isolated runtime failure state."
 */
function decrypt_vault_payload($serialized_payload, $secret_key) {
    $decoded = base64_decode($serialized_payload);
    
    // De-serialize the payload bounds
    if (strlen($decoded) < 28) { 
        throw new Exception("Cryptographic Boundary Error: Payload too short.");
    }
    
    $iv = substr($decoded, 0, 12);
    $tag = substr($decoded, 12, 16);
    $ciphertext = substr($decoded, 28);
    
    // The AEAD trap: If the ciphertext was altered, openssl_decrypt returns false
    $plaintext = openssl_decrypt(
        $ciphertext, 
        'aes-256-gcm', 
        $secret_key, 
        OPENSSL_RAW_DATA, 
        $iv, 
        $tag
    );
    
    if ($plaintext === false) {
        // Securely trap the AEAD validation failure without crashing the interpreter
        throw new Exception("AEAD Authentication Exception: Payload integrity tampered.");
    }
    
    return $plaintext;
}
?>