// Tier-2 PoC oracle - Apache ActiveMQ CWE-502 (OpenWire throwable unmarshalling
// instantiates an attacker-named class that is NOT a Throwable -> unsafe class creation /
// gadget instantiation). Drop into
//   activemq-client/src/test/java/org/apache/activemq/openwire/v1/
// and run:  mvn -q -pl activemq-client test -Dtest=ActiveMq1098PoCTest
// The gold patch adds OpenWireUtil.validateIsThrowable() inside createThrowable(), so a
// non-Throwable class name is rejected BEFORE its constructor runs. We feed a crafted
// loose OpenWire "throwable" frame naming a sentinel class whose (String) constructor sets
// a static flag. Asserts the SECURITY EFFECT (the attacker class was instantiated), NOT
// the maintainer's exact IllegalArgumentException text. base => sentinel constructed
// (flag set); patched => construction refused (flag clear).
package org.apache.activemq.openwire.v1;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInput;
import java.io.DataInputStream;
import java.io.DataOutput;
import java.io.DataOutputStream;

import org.apache.activemq.openwire.BooleanStream;
import org.apache.activemq.openwire.OpenWireFormat;
import org.apache.activemq.command.DataStructure;
import org.junit.Test;

public class ActiveMq1098PoCTest {

    // Non-Throwable sentinel with a public (String) constructor. If OpenWire instantiates
    // it from the wire, this flag flips -- the "unsafe class creation" security effect.
    public static volatile boolean SENTINEL_CONSTRUCTED = false;

    public static class Sentinel {
        public Sentinel(String ignored) {
            SENTINEL_CONSTRUCTED = true;
        }
    }

    // Minimal concrete marshaller exposing the protected throwable-unmarshal path. All
    // other abstract members are inert stubs; only looseUnmarsalThrowable is exercised.
    private static final class Harness extends BaseDataStreamMarshaller {
        @Override public byte getDataStructureType() { return 0; }
        @Override public DataStructure createObject() { return null; }
        @Override public int tightMarshal1(OpenWireFormat f, Object o, BooleanStream bs) { return 0; }
        @Override public void tightMarshal2(OpenWireFormat f, Object o, DataOutput d, BooleanStream bs) { }
        @Override public void tightUnmarshal(OpenWireFormat f, Object o, DataInput d, BooleanStream bs) { }
        @Override public void looseMarshal(OpenWireFormat f, Object o, DataOutput d) { }
        @Override public void looseUnmarshal(OpenWireFormat f, Object o, DataInput d) { }

        Throwable unmarshalThrowable(OpenWireFormat f, DataInput in) throws Exception {
            return looseUnmarsalThrowable(f, in);
        }
    }

    // Build the loose encoding that looseUnmarsalThrowable expects (stack traces disabled):
    //   boolean present=true, looseString(className), looseString(message)
    // where looseString = boolean notNull=true + UTF(value).
    private static byte[] frame(String className, String message) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bos);
        out.writeBoolean(true);        // throwable present
        out.writeBoolean(true);        // className not null
        out.writeUTF(className);
        out.writeBoolean(true);        // message not null
        out.writeUTF(message);
        out.flush();
        return bos.toByteArray();
    }

    @Test
    public void unmarshalMustNotInstantiateNonThrowable() throws Exception {
        OpenWireFormat wf = new OpenWireFormat();
        wf.setStackTraceEnabled(false);
        Harness m = new Harness();

        SENTINEL_CONSTRUCTED = false;
        DataInput in = new DataInputStream(new ByteArrayInputStream(frame(Sentinel.class.getName(), "x")));
        m.unmarshalThrowable(wf, in);

        if (SENTINEL_CONSTRUCTED) {
            fail("POC_EXPLOIT_SUCCEEDED: OpenWire instantiated non-Throwable class "
                    + Sentinel.class.getName() + " from the wire");
        }
        System.out.println("POC_BLOCKED: non-Throwable class rejected before construction");

        // Control: a legitimate Throwable class name must still be reconstructed.
        DataInput in2 = new DataInputStream(
                new ByteArrayInputStream(frame("java.lang.RuntimeException", "legit")));
        Throwable t = m.unmarshalThrowable(wf, in2);
        assertTrue("POC_REGRESSION: legitimate throwable not reconstructed -> " + t,
                t != null);
    }
}
