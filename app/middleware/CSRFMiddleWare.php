<?php 



function validateCSRFToken($csrfToken) {
        if(!$csrfToken){
            http_response_code(401);
            echo json_encode(['error' => 'CSRF token is missing in header']);
            exit;
        }
        if(isset($_SESSION['csrf_token']) == false){
            http_response_code(401);
            echo json_encode(['error' => 'CSRF token is missing in session please login first']);
            exit;
        }
    if(!hash_equals($_SESSION['csrf_token'], $csrfToken)) {
        http_response_code(401);
        echo json_encode(['error' => 'CSRF token mismatch']);
        exit;
    }
}

?>