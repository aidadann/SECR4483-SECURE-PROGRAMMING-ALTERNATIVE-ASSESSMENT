<?php
// search.php - Patient & Medical Record Search Proxy
// SECURE REFACTORING APPLIED
require_once 'db_config.php'; // Ensure db_config.php initializes a PDO instance as $pdo

$keyword = $_GET['keyword'] ?? '';

/* 
 * VULNERABILITY FIXED: SQL Injection (SQLi)
 * REASON: Raw string concatenation allowed user input to alter the AST of the SQL query.
 * ATTACK PREVENTED: Data Exfiltration & Authentication Bypass via SQL injection.
 * SECURE CODING PRINCIPLE APPLIED: Separation of Data and Command (Parameterized Queries).
 * WHY EXPLOIT NO LONGER WORKS: The PDO driver sends the query structure and the data parameters
 * separately to the RDBMS. The data is never compiled as executable instruction, neutralizing injection syntax.
 * POTENTIAL REMAINING LIMITATIONS: A compromised high-privilege DB user (root) still poses a risk if other attack vectors exist. 
 */
$sql = "SELECT id, name, illness_history FROM patient_records WHERE name LIKE :keyword";
$stmt = $pdo->prepare($sql);

$searchParam = '%' . $keyword . '%';
$stmt->bindParam(':keyword', $searchParam, PDO::PARAM_STR);
$stmt->execute();

$results = $stmt->fetchAll(PDO::FETCH_ASSOC);

if (count($results) > 0) {
    foreach ($results as $row) {
        /*
         * VULNERABILITY FIXED: Reflected Cross-Site Scripting (XSS)
         * REASON: Context-agnostic echo allowed the browser to parse injected tags as HTML/JS.
         * ATTACK PREVENTED: Session Hijacking and Arbitrary JavaScript execution.
         * SECURE CODING PRINCIPLE APPLIED: Output Encoding (Context-Aware Sanitization).
         * WHY EXPLOIT NO LONGER WORKS: htmlspecialchars() converts special characters (like < and >)
         * into inert HTML entities (e.g., &lt;). The browser renders them safely as text instead of executing them.
         * POTENTIAL REMAINING LIMITATIONS: htmlspecialchars is only safe for HTML body context.
         */
        $safe_keyword = htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
        $safe_name = htmlspecialchars($row['name'], ENT_QUOTES, 'UTF-8');
        $safe_history = htmlspecialchars($row['illness_history'], ENT_QUOTES, 'UTF-8');
        
        echo "<div>Result found for keyword: " . $safe_keyword . "<br>";
        echo "Patient: " . $safe_name . " | History: " . $safe_history . "</div><hr>";
    }
} else {
    $safe_keyword = htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8');
    echo "No records found for: " . $safe_keyword;
}
?>