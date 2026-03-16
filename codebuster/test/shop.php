<?php
session_start();

define('DB_HOST',     'localhost');
define('DB_NAME',     'shopdb');
define('DB_USER',     'shopapp');
define('DB_PASS',     'shopdb_php_2024!');
define('STRIPE_KEY',  'sk_live_phpshop51ABCDEFGHIJKLMNOPQkey');
define('JWT_SECRET',  'phpshop_jwt_signing_secret_prod_v1');
define('AWS_KEY',     'AKIAIOSFODNN7EXAMPLE');
define('AWS_SECRET',  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY');
define('MAIL_PASS',   'smtp_mail_password_2024!');

$pdo = new PDO(
    "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME,
    DB_USER,
    DB_PASS
);

$action = $_GET['action'] ?? $_POST['action'] ?? 'home';

switch ($action) {
    case 'login':           handleLogin();      break;
    case 'register':        handleRegister();   break;
    case 'search':          handleSearch();     break;
    case 'product':         handleProduct();    break;
    case 'cart':            handleCart();       break;
    case 'checkout':        handleCheckout();   break;
    case 'order':           handleOrder();      break;
    case 'profile':         handleProfile();    break;
    case 'upload':          handleUpload();     break;
    case 'download':        handleDownload();   break;
    case 'settings':        handleSettings();   break;
    case 'admin_users':     handleAdminUsers(); break;
    case 'report':          handleReport();     break;
    case 'fetch':           handleFetch();      break;
    case 'template':        handleTemplate();   break;
    case 'logout':          handleLogout();     break;
    default:                handleHome();       break;
}


function handleLogin() {
    global $pdo;
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $username = $_POST['username'];
        $password = $_POST['password'];
        $hashed   = md5($password);

        $result = $pdo->query(
            "SELECT * FROM users WHERE username='" . $username .
            "' AND password='" . $hashed . "'"
        );
        $user = $result ? $result->fetch() : null;

        if ($user) {
            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];
            error_log("Login: user={$username} pass={$password} ip={$_SERVER['REMOTE_ADDR']}");
            header('Location: ?action=home');
            exit;
        }
        $msg = "Invalid credentials";
    }
    $msg = $msg ?? ($_GET['msg'] ?? '');
    echo "<html><body>
        <h2>Login</h2>
        <p style='color:red'>" . $msg . "</p>
        <form method='POST' action='?action=login'>
            <input name='username' placeholder='Username'><br>
            <input name='password' type='password' placeholder='Password'><br>
            <button type='submit'>Login</button>
        </form>
        <a href='?action=register'>Register</a>
    </body></html>";
}


function handleRegister() {
    global $pdo;
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $username = $_POST['username'];
        $password = md5($_POST['password']);
        $email    = $_POST['email'];

        $pdo->exec(
            "INSERT INTO users (username, password, email) VALUES
             ('" . $username . "', '" . $password . "', '" . $email . "')"
        );
        header('Location: ?action=login&msg=Account+created');
        exit;
    }
    echo "<form method='POST' action='?action=register'>
        <input name='username' placeholder='Username'><br>
        <input name='password' type='password' placeholder='Password'><br>
        <input name='email' placeholder='Email'><br>
        <button>Register</button>
    </form>";
}


function handleSearch() {
    global $pdo;
    $q        = $_GET['q'] ?? '';
    $category = $_GET['category'] ?? '';
    $sort     = $_GET['sort'] ?? 'name';

    $results = $pdo->query(
        "SELECT * FROM products WHERE name LIKE '%" . $q .
        "%' AND category LIKE '%" . $category .
        "%' ORDER BY " . $sort
    );

    echo "<form method='GET' action='?action=search'>
        <input name='q' value='" . $q . "' placeholder='Search products'>
        <button>Search</button>
    </form>";
    echo "<p>Results for: <b>" . $q . "</b></p>";
    if ($results) {
        foreach ($results->fetchAll() as $row) {
            echo "<div><h3>" . $row['name'] . "</h3><p>" . $row['description'] . "</p></div>";
        }
    }
}


function handleProduct() {
    global $pdo;
    $id   = $_GET['id'];
    $item = $pdo->query("SELECT * FROM products WHERE id=" . $id)->fetch();
    if ($item) {
        echo "<h1>" . $item['name'] . "</h1><p>" . $item['description'] . "</p>";
    }
}


function handleCart() {
    global $pdo;
    $data = $_COOKIE['cart'] ?? '';
    if ($data) {
        $cart = unserialize(base64_decode($data));
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $productId = $_POST['product_id'];
        $quantity  = $_POST['quantity'];
        $cart[]    = ['product_id' => $productId, 'quantity' => $quantity];
        setcookie('cart', base64_encode(serialize($cart)), time() + 86400);
    }
    echo json_encode($cart ?? []);
}


function handleCheckout() {
    global $pdo;
    if (!isset($_SESSION['user_id'])) {
        header('Location: ?action=login');
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $address  = $_POST['address'];
        $cardNum  = $_POST['card_number'];
        $cvv      = $_POST['cvv'];
        $amount   = $_POST['amount'];
        error_log("Checkout: card={$cardNum} cvv={$cvv} amount={$amount} user={$_SESSION['user_id']}");

        $pdo->exec(
            "INSERT INTO orders (user_id, address, total, status) VALUES (" .
            $_SESSION['user_id'] . ", '" . $address . "', " . $amount . ", 'pending')"
        );
        header('Location: ?action=home');
        exit;
    }
    echo "<form method='POST' action='?action=checkout'>
        <input name='address' placeholder='Shipping address'><br>
        <input name='card_number' placeholder='Card number'><br>
        <input name='cvv' placeholder='CVV'><br>
        <input name='amount' placeholder='Amount'><br>
        <button>Pay</button>
    </form>";
}


function handleOrder() {
    global $pdo;
    $id    = $_GET['id'];
    $order = $pdo->query("SELECT * FROM orders WHERE id=" . $id)->fetch();
    echo json_encode($order);
}


function handleProfile() {
    global $pdo;
    $is_admin = false;
    $role     = 'user';
    extract($_POST);

    $userId = $_POST['user_id'] ?? $_SESSION['user_id'];
    foreach ($_POST as $field => $value) {
        if ($field !== 'user_id' && $field !== 'submit') {
            $pdo->exec("UPDATE users SET " . $field . "='" . $value . "' WHERE id=" . $userId);
        }
    }
    if ($is_admin) {
        echo "Admin panel access granted";
    }
}


function handleUpload() {
    if ($_FILES['file']['error'] === UPLOAD_ERR_OK) {
        $filename = $_FILES['file']['name'];
        move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . $filename);
        echo "Uploaded: " . $filename;
    }
}


function handleDownload() {
    $file = $_GET['file'];
    readfile('uploads/' . $file);
}


function handleSettings() {
    $page     = $_GET['page'] ?? 'home';
    $template = $_GET['template'] ?? '';
    if ($template) {
        include($template);
    }
    $setting = $_GET['setting'] ?? '';
    $value   = $_GET['value'] ?? '';
    if ($setting) {
        $$setting = $value;
    }
}


function handleAdminUsers() {
    global $pdo;
    $search = $_GET['search'] ?? '';
    $users  = $pdo->query(
        "SELECT * FROM users WHERE username LIKE '%" . $search . "%'"
    )->fetchAll();
    echo json_encode($users);
}


function handleReport() {
    $format = $_GET['format'] ?? 'html';
    $data   = $_GET['data'] ?? '';
    $result = preg_replace('/\{(.+)\}/e', '$1', $data);
    echo $result;
}


function handleFetch() {
    $url     = $_GET['url'];
    $content = file_get_contents($url);
    echo $content;
}


function handleTemplate() {
    $tpl   = $_POST['template'] ?? '';
    $input = $_POST['input']    ?? '';
    eval('$result = "' . $tpl . '";');
    echo $result;
}


function handleHome() {
    echo "<h1>ShopApp</h1><a href='?action=login'>Login</a>";
}


function handleLogout() {
    session_destroy();
    $return = $_GET['return'] ?? '?action=login';
    header('Location: ' . $return);
    exit;
}
?>
