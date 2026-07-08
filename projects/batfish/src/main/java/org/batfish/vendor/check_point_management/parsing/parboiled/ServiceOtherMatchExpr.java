package org.batfish.vendor.check_point_management.parsing.parboiled;

import com.google.common.annotations.VisibleForTesting;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Parser for the {@code match} field of a CheckPoint service of type {@code service-other}.
 *
 * <p>This is a hand-written recursive-descent parser implementing the same PEG as an earlier
 * parboiled-based implementation. Ordered choice is realized by saving and restoring the input
 * position ({@link #_pos}) on a failed alternative; each {@code parseX} method returns {@code null}
 * (and restores the position) when it does not match. The produced AST is unchanged.
 */
public final class ServiceOtherMatchExpr {

  private final String _input;
  private int _pos;

  private ServiceOtherMatchExpr(String input) {
    _input = input;
    _pos = 0;
  }

  // TopLevel := WhiteSpace (Conjunction | <empty>) WhiteSpace EOI
  private @Nullable AstNode TopLevel() {
    whiteSpace();
    AstNode result = Conjunction();
    if (result == null) {
      result = EmptyAstNode.instance();
    }
    whiteSpace();
    if (_pos != _input.length()) {
      return null;
    }
    return result;
  }

  // Conjunction := Disjunction ("," Disjunction)*
  @Nullable
  AstNode Conjunction() {
    AstNode first = Disjunction();
    if (first == null) {
      return null;
    }
    BooleanExprAstNode acc = (BooleanExprAstNode) first;
    while (true) {
      int save = _pos;
      if (!literal(",")) {
        _pos = save;
        break;
      }
      AstNode next = Disjunction();
      if (next == null) {
        _pos = save;
        break;
      }
      acc = acc.and((BooleanExprAstNode) next);
    }
    return acc;
  }

  // Disjunction := Disjunct ("or" Disjunct)*
  private @Nullable AstNode Disjunction() {
    AstNode first = Disjunct();
    if (first == null) {
      return null;
    }
    BooleanExprAstNode acc = (BooleanExprAstNode) first;
    while (true) {
      int save = _pos;
      if (!literal("or")) {
        _pos = save;
        break;
      }
      AstNode next = Disjunct();
      if (next == null) {
        _pos = save;
        break;
      }
      acc = acc.or((BooleanExprAstNode) next);
    }
    return acc;
  }

  // Disjunct := ParentheticalBooleanExpr | AtomicBooleanExpr
  private @Nullable AstNode Disjunct() {
    AstNode paren = ParentheticalBooleanExpr();
    if (paren != null) {
      return paren;
    }
    return AtomicBooleanExpr();
  }

  // ParentheticalBooleanExpr := "(" Conjunction ")"
  private @Nullable AstNode ParentheticalBooleanExpr() {
    int start = _pos;
    if (!literal("(")) {
      return null;
    }
    AstNode inner = Conjunction();
    if (inner == null || !literal(")")) {
      _pos = start;
      return null;
    }
    return inner;
  }

  // AtomicBooleanExpr := DirectionExpr | DportExpr | UhDportExpr | Tcp | Udp | UnhandledExpr
  private @Nullable AstNode AtomicBooleanExpr() {
    AstNode result = DirectionExpr();
    if (result != null) {
      return result;
    }
    result = DportExpr();
    if (result != null) {
      return result;
    }
    result = UhDportExpr();
    if (result != null) {
      return result;
    }
    result = Tcp();
    if (result != null) {
      return result;
    }
    result = Udp();
    if (result != null) {
      return result;
    }
    return UnhandledExpr();
  }

  // DportExpr := "dport" Comparator Uint16Expr
  private @Nullable AstNode DportExpr() {
    int start = _pos;
    if (!literal("dport")) {
      return null;
    }
    AstNode comparator = Comparator();
    if (comparator == null) {
      _pos = start;
      return null;
    }
    AstNode value = Uint16Expr();
    if (value == null) {
      _pos = start;
      return null;
    }
    return new DportAstNode(
        matchSince(start), (ComparatorAstNode) comparator, (Uint16AstNode) value);
  }

  // UhDportExpr := "uh_dport" Comparator Uint16Expr
  private @Nullable AstNode UhDportExpr() {
    int start = _pos;
    if (!literal("uh_dport")) {
      return null;
    }
    AstNode comparator = Comparator();
    if (comparator == null) {
      _pos = start;
      return null;
    }
    AstNode value = Uint16Expr();
    if (value == null) {
      _pos = start;
      return null;
    }
    return new UhDportAstNode(
        matchSince(start), (ComparatorAstNode) comparator, (Uint16AstNode) value);
  }

  // Uint16Expr := "LOW_UDP_PORT" | Uint16
  @Nullable
  AstNode Uint16Expr() {
    int start = _pos;
    if (literal("LOW_UDP_PORT")) {
      return Uint16AstNode.of(LOW_UDP_PORT);
    }
    _pos = start;
    return Uint16();
  }

  // Uint16 := Number WhiteSpace
  private @Nullable AstNode Uint16() {
    String number = number();
    if (number == null) {
      return null;
    }
    Uint16AstNode result = Uint16AstNode.of(number);
    whiteSpace();
    return result;
  }

  // Comparator := "=" | "<=" | "<" | ">=" | ">"  (order matters: longest match first)
  @Nullable
  AstNode Comparator() {
    if (literal("=")) {
      return EqualsAstNode.instance();
    }
    if (literal("<=")) {
      return LessThanOrEqualsAstNode.instance();
    }
    if (literal("<")) {
      return LessThanAstNode.instance();
    }
    if (literal(">=")) {
      return GreaterThanOrEqualsAstNode.instance();
    }
    if (literal(">")) {
      return GreaterThanAstNode.instance();
    }
    return null;
  }

  private @Nullable AstNode Tcp() {
    if (literal("tcp")) {
      return TcpAstNode.instance();
    }
    return null;
  }

  private @Nullable AstNode Udp() {
    if (literal("udp")) {
      return UdpAstNode.instance();
    }
    return null;
  }

  // DirectionExpr := Incoming | Outgoing
  private @Nullable AstNode DirectionExpr() {
    AstNode incoming = Incoming();
    if (incoming != null) {
      return incoming;
    }
    return Outgoing();
  }

  // Incoming := "direction" "=" "0"
  private @Nullable AstNode Incoming() {
    int start = _pos;
    if (literal("direction") && literal("=") && literal("0")) {
      return new IncomingAstNode(matchSince(start));
    }
    _pos = start;
    return null;
  }

  // Outgoing := "direction" "=" "1"
  private @Nullable AstNode Outgoing() {
    int start = _pos;
    if (literal("direction") && literal("=") && literal("1")) {
      return new OutgoingAstNode(matchSince(start));
    }
    _pos = start;
    return null;
  }

  // UnhandledExpr := (CallExpr | InExpr | UnhandledComparisonExpr | UnhandledWord)
  private @Nullable AstNode UnhandledExpr() {
    int start = _pos;
    if (CallExpr() || InExpr() || UnhandledComparisonExpr() || unhandledWord()) {
      return UnhandledAstNode.of(matchSince(start));
    }
    _pos = start;
    return null;
  }

  // InExpr := "<" UnhandledWord ("," UnhandledWord)* ">" "in" UnhandledWord
  private boolean InExpr() {
    int start = _pos;
    if (!literal("<") || !unhandledWord()) {
      _pos = start;
      return false;
    }
    while (true) {
      int save = _pos;
      if (!literal(",") || !unhandledWord()) {
        _pos = save;
        break;
      }
    }
    if (!literal(">") || !literal("in") || !unhandledWord()) {
      _pos = start;
      return false;
    }
    return true;
  }

  // UnhandledComparisonExpr := UnhandledWord Comparator UnhandledWord
  private boolean UnhandledComparisonExpr() {
    int start = _pos;
    if (unhandledWord() && Comparator() != null && unhandledWord()) {
      return true;
    }
    _pos = start;
    return false;
  }

  // CallExpr := UnhandledWord "(" (Conjunction ("," Conjunction)*)? ")"
  private boolean CallExpr() {
    int start = _pos;
    if (!unhandledWord() || !literal("(")) {
      _pos = start;
      return false;
    }
    int beforeArgs = _pos;
    if (Conjunction() != null) {
      while (true) {
        int save = _pos;
        if (!literal(",") || Conjunction() == null) {
          _pos = save;
          break;
        }
      }
    } else {
      _pos = beforeArgs;
    }
    if (!literal(")")) {
      _pos = start;
      return false;
    }
    return true;
  }

  // UnhandledWord := (not one of " (),=<>")+ WhiteSpace
  private boolean unhandledWord() {
    int start = _pos;
    while (_pos < _input.length() && " (),=<>".indexOf(_input.charAt(_pos)) < 0) {
      _pos++;
    }
    if (_pos == start) {
      return false;
    }
    whiteSpace();
    return true;
  }

  private void whiteSpace() {
    while (_pos < _input.length() && _input.charAt(_pos) == ' ') {
      _pos++;
    }
  }

  private @Nullable String number() {
    int start = _pos;
    while (_pos < _input.length() && Character.isDigit(_input.charAt(_pos))) {
      _pos++;
    }
    if (_pos == start) {
      return null;
    }
    return _input.substring(start, _pos);
  }

  /**
   * Matches a string literal followed by optional whitespace, mirroring the former parboiled {@code
   * fromStringLiteral}. Returns true and advances on success; returns false and does not advance on
   * failure.
   */
  private boolean literal(String string) {
    if (!_input.startsWith(string, _pos)) {
      return false;
    }
    _pos += string.length();
    whiteSpace();
    return true;
  }

  /** Returns the input matched from {@code start} to the current position, trimmed. */
  private String matchSince(int start) {
    return _input.substring(start, _pos).trim();
  }

  public static @Nonnull BooleanExprAstNode parse(String input) {
    return (BooleanExprAstNode) parse(input, ServiceOtherMatchExpr::TopLevel);
  }

  @VisibleForTesting
  static @Nonnull AstNode parse(
      String input, Function<ServiceOtherMatchExpr, AstNode> inputRuleGetter) {
    // Mirrors parboiled's BasicParseRunner: success is "the root rule matched at the start"; it is
    // the rule's own responsibility to require EOI (TopLevel does). A null return means no match.
    ServiceOtherMatchExpr parser = new ServiceOtherMatchExpr(input);
    AstNode result = inputRuleGetter.apply(parser);
    return result == null ? ErrorAstNode.instance() : result;
  }

  @VisibleForTesting static final int LOW_UDP_PORT = 1024;
}
