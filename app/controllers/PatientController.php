<?php
require_once __DIR__ . '/../models/Patient.php';
require_once __DIR__ . '/../helpers/response.php';
require_once __DIR__ . '/../helpers/JWT.php';
require_once __DIR__ . '/../helpers/encryption.php';

class PatientController {
    private $patient;
    public function __construct(PDO $pdo) {
        $this->patient = new Patient($pdo);
    }


    public function getPatients () {
        $rows = [];
        $patients = $this->patient->getAllPatients();
        foreach ($patients as $patient) {
            $rows [] = decryptData($patient, $_ENV["ENC_KEY"]);
        }
        if ($patients) {
            successResponse($rows, 200);
        }else {
            errorResponse('No patients found', 404);
        }
    }
    public function getPatientById($id) {
        $patient = $this->patient->getPatientById($id);
        $decryptedPatient = decryptData($patient, $_ENV["ENC_KEY"]);
        if ($patient) {
            successResponse($decryptedPatient, 200);
        }else {
            errorResponse('Patient not found', 404);
        }
    }
    public function createPatient ($name, $age, $gender, $phone, $address) {
        $key = $_ENV["ENC_KEY"];
        $data =[
            'name' => $name,
            'age' => $age,
            'gender' => $gender,
            'phone' => $phone,
            'address' => $address
        ];
      $encData = encryptData($data, $key);
    $patient =  $this->patient->create($encData['name'], $encData['age'], $encData['gender'], $encData['phone'], $encData['address']);

    if ($patient) {
        successResponse($patient, 'Patient created successfully', 201);
    } else {
        errorResponse('Failed to create patient', 500);

     }
    }
    
    public function updatePatient($id, $data){
        $key = $_ENV["ENC_KEY"];
        $encData = encryptData($data, $key);
        $patient = $this->patient->update($id, $encData);
        if ($patient) {
            successResponse($patient, 'Patient updated successfully', 200);
        } else {
            errorResponse('Failed to update patient', 500);
        }
    }

    public function deletePatient($id){
        $patient = $this->patient->delete($id);
        if ($patient) {
            successResponse($patient, 'Patient deleted successfully', 200);
        } else {
            errorResponse('Failed to delete patient', 500);
        }
    }
}



