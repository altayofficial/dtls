<?php

declare(strict_types=1);

namespace altay\dtls\tests;

use altay\dtls\FragmentReassembler;
use altay\dtls\HandshakeMessage;
use altay\dtls\Protocol;
use PHPUnit\Framework\TestCase;
use function memory_get_usage;
use function str_repeat;
use function strlen;
use function substr;

/**
 * The reassembler sees handshake fragments before anything about the peer has been verified, so
 * besides putting messages back together it has to keep what a fragment can ask for in check.
 */
final class FragmentReassemblerTest extends TestCase{

	private const TYPE = Protocol::HANDSHAKE_CLIENT_HELLO;

	private static function fragment(int $sequence, string $whole, int $offset, int $length) : HandshakeMessage{
		return new HandshakeMessage(self::TYPE, $sequence, substr($whole, $offset, $length), $offset, strlen($whole));
	}

	public function testFragmentsAreJoinedWhateverOrderTheyArriveIn() : void{
		$body = str_repeat("abcdefgh", 16);
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 64, 64));
		self::assertSame([], $reassembler->drain(), "half a message must not be released");

		$reassembler->push(self::fragment(0, $body, 0, 64));
		$messages = $reassembler->drain();

		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
		self::assertSame(self::TYPE, $messages[0]->type);
	}

	public function testMessagesAreReleasedInSequence() : void{
		$reassembler = new FragmentReassembler();

		$reassembler->push(new HandshakeMessage(self::TYPE, 1, "second"));
		self::assertSame([], $reassembler->drain(), "a message must wait for the one before it");

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "first"));
		$messages = $reassembler->drain();

		self::assertCount(2, $messages);
		self::assertSame("first", $messages[0]->body);
		self::assertSame("second", $messages[1]->body);
	}

	public function testFragmentAnnouncingAHugeMessageSetsNothingAside() : void{
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//the length field of the header is 24 bits wide, and an empty fragment is enough to carry it
		for($sequence = 0; $sequence < 8; $sequence++){
			$reassembler->push(new HandshakeMessage(self::TYPE, $sequence, "", 0, 0xffffff));
		}

		self::assertLessThan(1024 * 1024, memory_get_usage() - $before);
		self::assertSame([], $reassembler->drain());

		//the real message with that sequence number still gets through afterwards
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "hello"));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame("hello", $messages[0]->body);
	}

	public function testFragmentsFarAheadOfTheHandshakeAreDropped() : void{
		$reassembler = new FragmentReassembler();
		$before = memory_get_usage();

		//each of these is small, but there are 65536 sequence numbers to open a buffer for
		for($sequence = 100; $sequence < 5100; $sequence++){
			$reassembler->push(new HandshakeMessage(self::TYPE, $sequence, "", 0, 60000));
		}

		self::assertLessThan(4 * 1024 * 1024, memory_get_usage() - $before);
	}

	public function testFragmentRunningPastItsMessageIsDropped() : void{
		$reassembler = new FragmentReassembler();

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "overrun", 4, 8));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(new HandshakeMessage(self::TYPE, 0, "12345678"));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame("12345678", $messages[0]->body);
	}

	public function testFragmentDisagreeingOnTheMessageLengthIsDropped() : void{
		$body = "0123456789abcdef";
		$reassembler = new FragmentReassembler();

		$reassembler->push(self::fragment(0, $body, 0, 8));
		$reassembler->push(new HandshakeMessage(self::TYPE, 0, str_repeat("x", 32), 8, 40));
		self::assertSame([], $reassembler->drain());

		$reassembler->push(self::fragment(0, $body, 8, 8));
		$messages = $reassembler->drain();
		self::assertCount(1, $messages);
		self::assertSame($body, $messages[0]->body);
	}
}
