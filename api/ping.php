<?php
require_once __DIR__ . '/../config/db.php';
http_response_code(200);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
json_out(["status" => "awake"]);
?>