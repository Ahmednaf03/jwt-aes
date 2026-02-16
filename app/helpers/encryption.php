<?php 

function encryptData($data, $key) {
    $encrypted = [];

    $cipher = "aes-256-cbc";
    
foreach ($data as $field => $value) {
   

    $iv = random_bytes(openssl_cipher_iv_length($cipher));

    $ciphertext = openssl_encrypt(
        (string)$value,
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        $iv
    );

    $encrypted[$field] = base64_encode($iv . $ciphertext);
}

    return $encrypted;
}


function decryptData($data, $key) {
    $decrypted = [];
    $cipher = "aes-256-cbc";
    $ivLength = openssl_cipher_iv_length($cipher);

    foreach ($data as $field => $value) {

        if (in_array($field, ['id', 'created_at', 'updated_at'])) {
            $decrypted[$field] = $value;
            continue;
        }

        $decoded = base64_decode($value);
        $iv = substr($decoded, 0, $ivLength);
        $ciphertext = substr($decoded, $ivLength);

        $plain = openssl_decrypt(
            $ciphertext,
            $cipher,
            $key,
            OPENSSL_RAW_DATA,
            $iv
        );

        $decrypted[$field] = $plain;
    }

    return $decrypted;
}


?>