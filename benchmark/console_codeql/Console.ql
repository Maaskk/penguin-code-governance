/**
 * @name Classroom console output
 * @description Classroom style policy requires review of direct console output.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id java/penguin-classroom-console
 */
import java

from MethodCall call, FieldAccess receiver
where
  call.getMethod().hasName("println") and
  receiver = call.getQualifier() and
  receiver.getField().hasQualifiedName("java.lang", "System", "out")
select call, "Review this use of standard output under the classroom style policy."
