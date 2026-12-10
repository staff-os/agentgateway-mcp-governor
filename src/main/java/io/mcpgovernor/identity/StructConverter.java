package io.mcpgovernor.identity;

import com.google.protobuf.ListValue;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** google.protobuf.Struct <-> plain Java values. */
public final class StructConverter {

    private StructConverter() {
    }

    public static Map<String, Object> toMap(Struct s) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (s == null) {
            return out;
        }
        s.getFieldsMap().forEach((k, v) -> out.put(k, toJava(v)));
        return out;
    }

    public static Object toJava(Value v) {
        return switch (v.getKindCase()) {
            case NULL_VALUE, KIND_NOT_SET -> null;
            case BOOL_VALUE -> v.getBoolValue();
            case STRING_VALUE -> v.getStringValue();
            case NUMBER_VALUE -> {
                double d = v.getNumberValue();
                // CEL ints arrive as doubles; keep ids like 1001 readable.
                if (d == Math.rint(d) && !Double.isInfinite(d) && Math.abs(d) < 9.007199254740992E15) {
                    yield (long) d;
                }
                yield d;
            }
            case STRUCT_VALUE -> toMap(v.getStructValue());
            case LIST_VALUE -> {
                List<Object> l = new ArrayList<>();
                for (Value e : v.getListValue().getValuesList()) {
                    l.add(toJava(e));
                }
                yield l;
            }
        };
    }

    public static Struct toStruct(Map<String, ?> map) {
        Struct.Builder b = Struct.newBuilder();
        map.forEach((k, v) -> {
            if (v != null) {
                b.putFields(k, toValue(v));
            }
        });
        return b.build();
    }

    public static Value toValue(Object o) {
        if (o == null) {
            return Value.newBuilder().setNullValueValue(0).build();
        }
        if (o instanceof Boolean b) {
            return Value.newBuilder().setBoolValue(b).build();
        }
        if (o instanceof Number n) {
            return Value.newBuilder().setNumberValue(n.doubleValue()).build();
        }
        if (o instanceof Map<?, ?> m) {
            Struct.Builder sb = Struct.newBuilder();
            m.forEach((k, v) -> sb.putFields(String.valueOf(k), toValue(v)));
            return Value.newBuilder().setStructValue(sb).build();
        }
        if (o instanceof Iterable<?> it) {
            ListValue.Builder lb = ListValue.newBuilder();
            it.forEach(e -> lb.addValues(toValue(e)));
            return Value.newBuilder().setListValue(lb).build();
        }
        return Value.newBuilder().setStringValue(String.valueOf(o)).build();
    }
}
