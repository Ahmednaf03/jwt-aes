<?php 
require_once __DIR__ . '/../models/User.php';
require_once __DIR__ . '/../helpers/response.php';
require_once __DIR__ . '/../helpers/JWT.php';

class AuthController {

 private User $userModel;
    // db model initialisation through constructor 
    public function __construct(PDO $pdo){
        $this->userModel = new User($pdo);
    }

    public function login($data) {
        $email = trim($data['email'] ?? '');
        $password = trim($data['password'] ?? '');

        if ($email === '' || $password === '') {
            errorResponse('Email and password are required', 400);
            return;
        }
        $emailHash = hash_hmac('sha256', $email, $_ENV["EMAIL_SECRET"]);
        

        $user = $this->userModel->getByEmailHash($emailHash);
        if (!$user || !password_verify($password, $user['password'])) {
            errorResponse('Invalid email or password', 401);
            return;
        }

        //CSRF token generation
        $csrfToken = bin2hex(random_bytes(32));
        if(session_status() == PHP_SESSION_NONE){
            session_start();
        }
        $_SESSION['csrf_token'] = $csrfToken;
        // Generate JWT
        $token = generateToken($user["id"], $user["email"]);
        successResponse(['token' => $token,'csrf_token'=>$csrfToken], 'Login successful', 200);

        // update refresh token right away after login 
        $refreshToken = bin2hex(random_bytes(64));
        $refreshTokenHash = password_hash($refreshToken, PASSWORD_DEFAULT);

            $refreshExpiry = date(
            'Y-m-d H:i:s',
             time() + (60 * 60 * 24 * 7) // 7 days
                );
        // insert into refresh_token table
        $this->userModel->insertRefreshToken($user['id'], $refreshTokenHash, $refreshExpiry);
        //set in cookie for generating new access tokens later

        setcookie(
    'refresh_token',
    $refreshTokenHash,
    [
        'expires'  => time() + (60 * 60 * 24 * 7), // 7 days validity 
        'path'     => '/',
        'secure'   => true,      // HTTPS required
        'httponly' => true,      // JS cannot read
        'samesite' => 'Strict'   // restricts other site from accessing this cookie
    ]
);


    }


public function refresh(){
    //check cookie for refresh token
    if (!isset($_COOKIE['refresh_token'])) {
        errorResponse('Refresh token missing', 401);
    }

    $refreshToken = $_COOKIE['refresh_token'];
    // $hashed = hash('sha256', $refreshToken);

    $stmt = $this->userModel->getUserByRefreshToken(
        $refreshToken
    );

    $user = $stmt;

    if (!$user) {
        errorResponse('Invalid refresh token or refresh token is missing in db', 401);
        exit;
    }

    if (strtotime($user['expires_at']) < time()) {
        errorResponse('Refresh token expired', 401);
        exit;
    }

    // Issue NEW access token
    $accessToken = generateToken($user["user_id"], $user["email"]);

    successResponse([
        'access_token' => $accessToken,
        'expires_in' => 900
    ], 'Refresh successful', 200);

/* refresh token rotation once new access token
    is issued, create new refresh token and invalidate old one
*/
$newRefreshToken = bin2hex(random_bytes(64));
$newHash = hash('sha256', $newRefreshToken);

$newExpiry = date(
    'Y-m-d H:i:s',
    time() + (60 * 60 * 24 * 7)
);

// update the refresh token
$stmt = $this->userModel->refreshRotation($user['refresh_id'], $newHash, $newExpiry);

setcookie(
    'refresh_token',
    $newHash,
    [
        'expires' => time() + (60 * 60 * 24 * 7),
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict'
    ]
);

}

public function logout(){
    if(!isset($_SESSION['csrf_token'])){
        errorResponse('login first', 401);
        exit;
    }
    if(session_status() == PHP_SESSION_NONE){
        session_start();
    }
    unset($_SESSION['csrf_token']);
    session_destroy();
    successResponse(null, 'Logout successful', 200);
    setcookie(
    'refresh_token',
    '',
    [
        'expires' => time() - (60 * 60 * 24 * 7),
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict'
    ]
);
}

    public function register($data) {
        $name = trim($data['name'] ?? '');
        $email = trim($data['email'] ?? '');
        $password = trim($data['password'] ?? '');
        $role = trim($data['role'] ?? '');
        $emailHash = hash_hmac('sha256', $email, $_ENV["EMAIL_SECRET"]);
        
        $plainData =[
            'name' => $name,
            'email' => $email,
        ];
        if ($email === '' || $password === ''|| $role === ''|| $name === '') {
            errorResponse('Email and password are required', 400);
            return;
        }

        if ($this->userModel->getByEmailHash($emailHash)) {
            errorResponse('Email already exists', 409);
            return;
        }
        $encData = encryptData($plainData, $_ENV["ENC_KEY"]);
        $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
        $this->userModel->create($encData['name'],$encData['email'], $hashedPassword,$role,$emailHash);
        successResponse(null, 'Registration successful', 201);
    }
    public function unAuthorized() {
        errorResponse('Unauthorized, admin access only', 401);
    }

}

?>