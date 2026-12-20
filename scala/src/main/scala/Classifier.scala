/** Optional advisory classifier.
  *
  * This module is not part of the vault cryptographic boundary.
  * Do not print, log, or persist supplied text. Clipboard actions must
  * remain user-confirmed.
  */
object Classifier:
  final case class Result(category: String, confidence: Double)

  def classify(_text: String): Result =
    Result("unclassified", 0.0)
