package com.example.login_detection.ml;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import static com.example.login_detection.ml.MlTrainingEvaluation.*;

/** Runs under mvn test, or run main directly. No Spring context, DB or mail required. */
public final class MlEvaluationSelfTest {
    private static int checks;

    @Test
    void allChecksPass() {
        checks = 0;
        main(new String[0]);
    }
    public static void main(String[] args) {
        var rows = List.of(s("a", 1, .9), s("b", 1, .7), s("c", 0, .8), s("d", 0, .2),
                s("e", 0, null), s("f", 1, null));
        Counts c = counts(rows, .7);
        check(c.tp() == 2 && c.fp() == 1 && c.tn() == 1 && c.fn() == 0, "confusion counts and inclusive threshold");
        check(c.unknownNormal() == 1 && c.unknownAttack() == 1 && c.eligible() == 4, "unknown excluded");
        near(c.precision(), 2.0 / 3, "precision");
        near(c.recall(), 1, "recall");
        near(c.f1(), .8, "F1");
        near(c.fpr(), .5, "FPR");
        near(selectThreshold(rows, 0), .9, "zero FPR selects .9");
        near(selectThreshold(rows, .5), .7, "recall objective selects .7");
        var tied = List.of(s("a", 1, .5), s("b", 0, .5));
        check(selectThreshold(tied, 0) > .5, "equal scores cannot split labels");
        near(selectThreshold(tied, 1), .5, "inclusive equal-score group");
        check(Double.isNaN(counts(rows, 2).precision()), "no predicted positives gives N/A precision");
        check(Double.isNaN(counts(List.of(s("x", 0, .1)), .5).recall()), "no attacks gives N/A recall");
        rejects(() -> selectThreshold(rows, -.1), "invalid FPR rejected");
        rejects(() -> selectThreshold(List.of(s("x", 0, .1)), .05), "missing class rejected");
        rejects(() -> checkDisjoint(List.of(rows.getFirst().row()), List.of(rows.getFirst().row())), "split overlap rejected");
        String complete = "synthetic-v1,validation,id1,user1,USUAL,0,0,0,5,true,false,false";
        Row known = parse(csv(complete), "validation").getFirst();
        check(known.vector() != null && known.vector()[1] == 0, "known zero interval preserved");
        Row unknown = parse(csv("synthetic-v1,validation,id2,user2,NEW_LEGITIMATE,0,0,,0,false,,"), "validation").getFirst();
        check(unknown.vector() == null, "blank unknowns remain unscored");
        check(parse(csv(complete.replace(",0,0,0,5,", ",1,0,0,5,")), "validation").getFirst().vector()[1] == known.vector()[1], "label not a feature");
        rejects(() -> parse(csv(complete), "test"), "wrong split rejected");
        rejects(() -> parse(csv(complete.replace("true", "TRUE")), "validation"), "invalid boolean rejected");
        rejects(() -> parse(csv(complete.replace(",0,0,0,5,", ",0,1,601,5,")), "validation"), "inconsistent time/failure rejected");
        rejects(() -> parse(csv(complete.replace(",5,true", ",0,true")), "validation"), "inconsistent history rejected");
        rejects(() -> parse(csv(complete.replace(",0,0,0,5,", ",0,-1,0,5,")), "validation"), "negative count rejected");
        rejects(() -> parse(csv(complete.replace(",0,0,0,5,", ",2,0,0,5,")), "validation"), "invalid label rejected");
        System.out.println("PASS: " + checks + " evaluation checks");
    }
    private static Scored s(String id, int label, Double score) {
        return new Scored(new Row(id, "user-" + id, "TEST", label, score == null ? null : new double[]{0, 0, 0, 0}), score);
    }
    private static byte[] csv(String row) { return (HEADER + "\n" + row + "\n").getBytes(StandardCharsets.UTF_8); }
    private static void check(boolean pass, String name) {
        if (!pass) throw new AssertionError(name);
        checks++;
    }
    private static void near(double actual, double expected, String name) { check(Math.abs(actual - expected) < 1e-12, name); }
    private static void rejects(Runnable fn, String name) {
        try { fn.run(); } catch (IllegalArgumentException expected) { checks++; return; }
        throw new AssertionError(name);
    }
}
