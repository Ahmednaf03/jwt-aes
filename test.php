<?php
$data = [
    
    'name' => 'ahamed',
    'age' => 22,
    'gender' => 'male',
    'phone' => 1234567890,
    'address' => 'california'


];
$cipher = "aes-256-cbc";

$key = '12345678901234567890123456789012';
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
    echo $field . " : " . $encrypted[$field] . "<br>";
}
