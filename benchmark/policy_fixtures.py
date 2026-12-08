"""Non-executed synthetic positive/negative source for policy acceptance."""
CWE_BY_RULE={
    "review-md5":"CWE-328","weak-java-digest":"CWE-328",
    "review-python-shell":"CWE-78","review-python-yaml-loader":"CWE-502",
    "review-python-pickle":"CWE-502","review-python-eval":"CWE-95",
    "review-python-tls-disabled":"CWE-295","review-python-sql-concat":"CWE-89",
    "review-python-mktemp":"CWE-377","review-java-sql-concat":"CWE-89",
    "review-java-des":"CWE-327","review-js-innerhtml":"CWE-79","review-js-eval":"CWE-95",
}
VULNERABLE={
"example.py":'''import subprocess, yaml, pickle, requests, tempfile, hashlib
def inspect(value, cursor):
    subprocess.run(value, shell=True)
    yaml.load(value, Loader=yaml.Loader)
    pickle.loads(value)
    eval(value)
    requests.get(value, verify=False)
    cursor.execute("SELECT name FROM records WHERE id=" + value)
    tempfile.mktemp()
    hashlib.md5(value)
''',
"Example.java":'''class Example {
  void inspect(java.sql.Statement statement, String value) throws Exception {
    statement.executeQuery("SELECT name FROM records WHERE id=" + value);
    javax.crypto.Cipher.getInstance("DES");
    java.security.MessageDigest.getInstance("MD5");
  }
}
''',
"example.js":'''function inspect(element, value) {
  element.innerHTML = value;
  eval(value);
}
''',
}
FIXED={
"example.py":'''import subprocess, yaml, json, ast, requests, tempfile, hashlib
def inspect(value, cursor):
    subprocess.run(["echo", value], shell=False)
    yaml.safe_load(value)
    json.loads(value)
    ast.literal_eval(value)
    requests.get(value, verify=True)
    cursor.execute("SELECT name FROM records WHERE id=?", (value,))
    tempfile.NamedTemporaryFile()
    hashlib.sha256(value)
''',
"Example.java":'''class Example {
  void inspect(java.sql.Connection connection, String value) throws Exception {
    java.sql.PreparedStatement statement = connection.prepareStatement("SELECT name FROM records WHERE id=?");
    statement.setString(1, value);
    statement.executeQuery();
    javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
    java.security.MessageDigest.getInstance("SHA-256");
  }
}
''',
"example.js":'''function inspect(element, value) {
  element.textContent = value;
  JSON.parse(value);
}
''',
}
