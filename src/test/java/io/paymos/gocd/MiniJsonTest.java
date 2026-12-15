package io.paymos.gocd;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;

class MiniJsonTest {

    @Test
    void roundTripsComplexRfc8259Values() {
        Map<String, Object> original = new LinkedHashMap<>();
        original.put("str", "hello \"world\" \\ \b\f\n\r\t \u0001");
        original.put("unicode", "Привет \uD83D\uDE80");
        original.put("int", 1700000000L);
        original.put("neg", -42L);
        original.put("dec", new BigDecimal("10.50"));
        original.put("flag", true);
        original.put("empty", null);
        original.put("arr", List.of("a", 1L, false, Map.of("k", "v")));
        original.put("emptyObj", Map.of());
        original.put("emptyArr", List.of());

        String compact = MiniJson.stringify(original);
        Map<String, Object> parsed = MiniJson.parseObject(compact);

        assertEquals(original.get("str"), parsed.get("str"));
        assertEquals(original.get("unicode"), parsed.get("unicode"));
        assertEquals(1700000000L, parsed.get("int"));
        assertEquals(-42L, parsed.get("neg"));
        assertEquals(new BigDecimal("10.50"), parsed.get("dec"));
        assertEquals(Boolean.TRUE, parsed.get("flag"));
        assertNull(parsed.get("empty"));
        assertTrue(MiniJson.prettyPrint(parsed).contains("\n  \"str\": "));
    }

    @Test
    void decodesEscapedSurrogatePair() {
        Map<String, Object> obj = MiniJson.parseObject("{\"rocket\":\"\\uD83D\\uDE80\",\"slash\":\"a\\/b\"}");
        assertEquals("\uD83D\uDE80", obj.get("rocket"));
        assertEquals("a/b", obj.get("slash"));
    }

    @Test
    void rejectsMalformedAndUnsafeJson() {
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(null));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(""));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("{\"a\":1,\"a\":2}"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("{\"a\":1,}"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("[1,]"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("{\"a\":01}"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("{\"a\":1} trailing"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("\"raw\nnewline\""));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("\"\\uD83D\""));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("\"\\uDE80\""));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse("\"\\x\""));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parseObject("[]"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parseArray("{}"));

        // Nesting depth cap (> 64)
        String deep = "[".repeat(65) + "]".repeat(65);
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(deep));

        // Huge number token cap (> 128 chars)
        String hugeNum = "1" + "0".repeat(130);
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(hugeNum));

        // Unpaired surrogate & non-finite numbers on serialization
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify("\uD83D"));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify(Double.NaN));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify(Float.POSITIVE_INFINITY));
    }

    @Test
    void formatsControlEscapesWithRootLocale() {
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-SA"));
            assertEquals("\"\\u0001\"", MiniJson.stringify("\u0001"));
        } finally {
            Locale.setDefault(previous);
        }
    }
}
