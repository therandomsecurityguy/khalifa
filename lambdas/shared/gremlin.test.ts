import { gremlinLiteral } from './gremlin';

describe('gremlinLiteral', () => {
  it('escapes backslashes and single quotes', () => {
    expect(gremlinLiteral("a'b\\c")).toBe("'a\\'b\\\\c'");
    expect(gremlinLiteral('arn:aws:iam::111122223333:user/deploy/access-key/AKIAEXAMPLE')).toBe(
      "'arn:aws:iam::111122223333:user/deploy/access-key/AKIAEXAMPLE'"
    );
  });
});
