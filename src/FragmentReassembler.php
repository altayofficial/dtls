<?php

declare(strict_types=1);

namespace altay\dtls;

/**
 * Rebuilds whole handshake messages out of the fragments that arrive.
 *
 * Fragments carrying the same message_seq belong to one message and are placed by offset, so
 * retransmissions that overlap differently to the original are harmless. A message is released
 * exactly once, in message_seq order, and only after every byte of it has been seen.
 */
final class FragmentReassembler{

	/**
	 * The longest message that is put back together. Only the certificate is of any size, and a
	 * chain far longer than a peer ever sends still fits in this.
	 */
	private const MAX_MESSAGE_LENGTH = 65535;

	/**
	 * How far past the next expected message a fragment may be. A flight is a handful of messages,
	 * so anything further ahead is not part of this handshake.
	 */
	private const MAX_SEQUENCE_AHEAD = 16;

	/**
	 * How many separate pieces of one message may be waiting for the bytes between them. Fragments
	 * that follow or overlap one another join into a single piece, so there is more than one only
	 * while something sent earlier is still missing.
	 */
	private const MAX_PIECES = 64;

	/**
	 * How many strings the bytes of one message may be held in before the ones that follow one
	 * another are put together. Bytes are kept as they came, so fragments of one byte would each
	 * leave an array entry behind otherwise.
	 */
	private const MAX_PARTS = 256;

	/**
	 * The pieces of a message are the byte ranges received so far, as [start, end), in order, and
	 * joined whenever they overlap or touch. The parts are the bytes of those ranges, each under
	 * the offset it starts at. No two parts overlap, and the body is built from them once, when
	 * the message is whole.
	 *
	 * @var array<int, array{type: int, length: int, pieces: list<array{int, int}>, parts: array<int, string>}>
	 */
	private array $partial = [];

	private int $nextSequence = 0;

	public function __construct(int $firstSequence = 0){
		$this->nextSequence = $firstSequence;
	}

	public function push(HandshakeMessage $fragment) : void{
		$sequence = $fragment->messageSequence;
		$length = $fragment->totalLength ?? strlen($fragment->body);
		$start = $fragment->fragmentOffset;
		$end = $start + strlen($fragment->body);
		if(
			$length > self::MAX_MESSAGE_LENGTH ||
			$end > $length ||
			($end === $start && $length > 0) ||
			$sequence < $this->nextSequence ||
			$sequence >= $this->nextSequence + self::MAX_SEQUENCE_AHEAD ||
			(isset($this->partial[$sequence]) && (
				$this->partial[$sequence]["length"] !== $length ||
				$this->partial[$sequence]["type"] !== $fragment->type
			))
		){
			//a message is opened by its first fragment, before anything about the peer has been
			//checked, so what a fragment may ask for has to be bounded here. A message that was
			//released already is behind the next expected one, and an empty fragment of a message
			//that has a body brings nothing. A fragment has to agree with the ones held for its
			//message on the length and on the type, or they would be released as something else.
			//A bad one is dropped like any other invalid record rather than failing the handshake
			return;
		}
		if(!isset($this->partial[$sequence])){
			$this->partial[$sequence] = [
				"type" => $fragment->type,
				"length" => $length,
				"pieces" => [],
				"parts" => []
			];
		}
		if($length === 0){
			//a message without a body is whole as soon as it is known
			return;
		}

		$slot = &$this->partial[$sequence];
		[$pieces, $missing] = self::join($slot["pieces"], $start, $end);
		if($missing === [] || count($pieces) > self::MAX_PIECES){
			//either all of it is held already, as with a retransmission, or it is one separate piece
			//too many. The peer sends that one again if it was a real one, and by then what is
			//missing in between may have arrived
			return;
		}

		//only the bytes that were missing are kept, so what is held is never copied or written over
		foreach($missing as [$from, $to]){
			$slot["parts"][$from] = substr($fragment->body, $from - $start, $to - $from);
		}
		$slot["pieces"] = $pieces;
		if(count($slot["parts"]) > self::MAX_PARTS){
			$slot["parts"] = self::gather($slot["parts"]);
		}
	}

	/**
	 * Adds the range [start, end) to the pieces of a message.
	 *
	 * @param list<array{int, int}> $pieces
	 *
	 * @return array{list<array{int, int}>, list<array{int, int}>} the pieces with the range joined
	 *                                                             in, and what no piece held of it
	 */
	private static function join(array $pieces, int $start, int $end) : array{
		$joined = [];
		$missing = [];
		$placed = false;
		$reached = $start;
		$last = $end;
		foreach($pieces as [$from, $to]){
			if($to < $start){
				$joined[] = [$from, $to];
			}elseif($from > $end){
				if(!$placed){
					$joined[] = [$start, $end];
					$placed = true;
				}
				$joined[] = [$from, $to];
			}else{
				//overlaps the new range or touches it: the new range takes it in
				if($from > $reached){
					$missing[] = [$reached, $from];
				}
				$reached = max($reached, $to);
				$start = min($start, $from);
				$end = max($end, $to);
			}
		}
		if(!$placed){
			$joined[] = [$start, $end];
		}
		if($reached < $last){
			$missing[] = [$reached, $last];
		}

		return [$joined, $missing];
	}

	/**
	 * Puts the parts that follow one another into one string, which leaves one part for each piece.
	 *
	 * @param array<int, string> $parts
	 *
	 * @return array<int, string>
	 */
	private static function gather(array $parts) : array{
		ksort($parts);
		$gathered = [];
		$run = [];
		$runStart = 0;
		$runEnd = 0;
		foreach($parts as $offset => $bytes){
			if($offset !== $runEnd && $run !== []){
				$gathered[$runStart] = implode("", $run);
				$run = [];
			}
			if($run === []){
				$runStart = $offset;
			}
			$run[] = $bytes;
			$runEnd = $offset + strlen($bytes);
		}
		if($run !== []){
			$gathered[$runStart] = implode("", $run);
		}

		return $gathered;
	}

	/**
	 * Returns the messages that are now complete, in order, and never returns one twice.
	 *
	 * @return HandshakeMessage[]
	 */
	public function drain() : array{
		$ready = [];

		while(isset($this->partial[$this->nextSequence])){
			$slot = $this->partial[$this->nextSequence];
			if(!$this->isComplete($slot)){
				break;
			}

			//the parts of a whole message follow one another from its first byte to its last
			$body = self::gather($slot["parts"])[0] ?? "";
			$ready[] = new HandshakeMessage($slot["type"], $this->nextSequence, $body);
			unset($this->partial[$this->nextSequence]);
			$this->nextSequence++;
		}

		return $ready;
	}

	/**
	 * @param array{type: int, length: int, pieces: list<array{int, int}>, parts: array<int, string>} $slot
	 */
	private function isComplete(array $slot) : bool{
		//pieces that touch are joined, so a whole message is one piece from its first byte to its last
		return $slot["length"] === 0 || $slot["pieces"] === [[0, $slot["length"]]];
	}
}
