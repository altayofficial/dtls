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
	 * The pieces of a message are the byte ranges received so far, as [start, end), in order, and
	 * joined whenever they overlap or touch.
	 *
	 * @var array<int, array{type: int, length: int, body: string, pieces: list<array{int, int}>}>
	 */
	private array $partial = [];

	/** @var array<int, true> */
	private array $released = [];

	private int $nextSequence = 0;

	public function __construct(int $firstSequence = 0){
		$this->nextSequence = $firstSequence;
	}

	/**
	 * Marks every message up to (but excluding) the given sequence as already handled.
	 *
	 * Used after a HelloVerifyRequest exchange, where the cookie round trip is not part of the
	 * handshake proper and must not be replayed into the transcript.
	 */
	public function skipTo(int $sequence) : void{
		for($i = $this->nextSequence; $i < $sequence; $i++){
			$this->released[$i] = true;
		}
		$this->nextSequence = $sequence;
	}

	public function push(HandshakeMessage $fragment) : void{
		$sequence = $fragment->messageSequence;
		if(isset($this->released[$sequence])){
			//a retransmission of something already handed on
			return;
		}

		$length = $fragment->totalLength ?? strlen($fragment->body);
		$start = $fragment->fragmentOffset;
		$end = $start + strlen($fragment->body);
		if(
			$length > self::MAX_MESSAGE_LENGTH ||
			$end > $length ||
			($end === $start && $length > 0) ||
			$sequence < $this->nextSequence ||
			$sequence >= $this->nextSequence + self::MAX_SEQUENCE_AHEAD ||
			(isset($this->partial[$sequence]) && $this->partial[$sequence]["length"] !== $length)
		){
			//the buffer for a message is set aside from its first fragment, before anything about the
			//peer has been checked, so what a fragment may ask for has to be bounded here. An empty
			//fragment of a message that has a body brings nothing and is not worth keeping track of.
			//A bad one is dropped like any other invalid record rather than failing the handshake
			return;
		}
		if(!isset($this->partial[$sequence])){
			$this->partial[$sequence] = [
				"type" => $fragment->type,
				"length" => $length,
				"body" => str_repeat("\x00", $length),
				"pieces" => []
			];
		}
		if($length === 0){
			//a message without a body is whole as soon as it is known
			return;
		}

		$pieces = self::join($this->partial[$sequence]["pieces"], $start, $end);
		if(count($pieces) > self::MAX_PIECES){
			//one separate piece too many. The peer sends it again if it was a real one, and by then
			//what is missing in between may have arrived
			return;
		}

		$slot = &$this->partial[$sequence];
		$slot["body"] = substr_replace($slot["body"], $fragment->body, $start, $end - $start);
		$slot["pieces"] = $pieces;
		unset($slot);
	}

	/**
	 * Adds the range [start, end) to the pieces of a message.
	 *
	 * @param list<array{int, int}> $pieces
	 *
	 * @return list<array{int, int}>
	 */
	private static function join(array $pieces, int $start, int $end) : array{
		$joined = [];
		$placed = false;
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
				$start = min($start, $from);
				$end = max($end, $to);
			}
		}
		if(!$placed){
			$joined[] = [$start, $end];
		}

		return $joined;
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

			$ready[] = new HandshakeMessage($slot["type"], $this->nextSequence, $slot["body"]);
			$this->released[$this->nextSequence] = true;
			unset($this->partial[$this->nextSequence]);
			$this->nextSequence++;
		}

		return $ready;
	}

	/**
	 * @param array{type: int, length: int, body: string, pieces: list<array{int, int}>} $slot
	 */
	private function isComplete(array $slot) : bool{
		//pieces that touch are joined, so a whole message is one piece from its first byte to its last
		return $slot["length"] === 0 || $slot["pieces"] === [[0, $slot["length"]]];
	}
}
