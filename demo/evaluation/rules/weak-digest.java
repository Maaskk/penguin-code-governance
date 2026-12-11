import java.security.MessageDigest;

class RuleSelfTest {
    void labelledRuleExamples() throws Exception {
        // ruleid: coursework-improved-weak-digest
        MessageDigest.getInstance("MD2");
        // ruleid: coursework-improved-weak-digest
        MessageDigest.getInstance("SHA-1");
        // ok: coursework-improved-weak-digest
        MessageDigest.getInstance("SHA-256");
    }

    void unresolvedExample(String selected) throws Exception {
        // ok: coursework-improved-weak-digest
        MessageDigest.getInstance(selected);
    }
}
