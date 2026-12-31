package jstream

import (
	"io"
	"sync/atomic"
)

const (
	chunk    = 4095 // ~4k
	maxUint  = ^uint(0)
	maxInt   = int64(maxUint >> 1)
	nullByte = byte(0)
)

type scanner struct {
	pos       int64           // position in reader
	ipos      int64           // internal buffer position
	ifill     int64           // internal buffer fill
	end       int64           // total bytes once prefetch finishes, maxInt until then
	eof       bool            // next tried to read past the last byte
	buf       [chunk + 1]byte // internal buffer (with a lookback size of 1)
	nbuf      [chunk]byte     // next internal buffer
	fillReq   chan struct{}
	fillReady chan int64
	readerErr error // underlying reader error, if any
}

func newScanner(r io.Reader) *scanner {
	sr := &scanner{
		end:     maxInt,
		fillReq: make(chan struct{}),
		// Let the single outstanding read finish even if the decoder
		// closes fillReq before consuming the prefetched chunk.
		fillReady: make(chan int64, 1),
	}

	go func() {
		var rpos int64 // total bytes read into buffer
		var readErr error
		defer func() {
			if readErr != io.EOF {
				sr.readerErr = readErr
			}
			atomic.StoreInt64(&sr.end, rpos)
			close(sr.fillReady)
		}()

		for range sr.fillReq {
			// Read may return data and an error together. Deliver the
			// bytes first and report the error on the next fill.
			var n int
			for n == 0 && readErr == nil {
				n, readErr = r.Read(sr.nbuf[:])
			}
			if n == 0 {
				return
			}

			rpos += int64(n)
			sr.fillReady <- int64(n)
		}
	}()

	sr.fillReq <- struct{}{} // initial fill

	return sr
}

// remaining returns the number of unread bytes
// if EOF for the underlying reader has not yet been found,
// maximum possible integer value will be returned
func (s *scanner) remaining() int64 {
	if atomic.LoadInt64(&s.end) == maxInt {
		return maxInt
	}
	return atomic.LoadInt64(&s.end) - s.pos
}

// read byte at current position (without advancing)
func (s *scanner) cur() byte { return s.buf[s.ipos] }

// read next byte
func (s *scanner) next() byte {
	if s.ipos == s.ifill {
		n, ok := <-s.fillReady
		if !ok {
			// Prefetch can finish while the last byte is still being decoded.
			s.eof = true
			return nullByte
		}

		s.ifill = n
		s.buf[0] = s.buf[s.ipos] // keep one byte of lookback across short reads
		copy(s.buf[1:], s.nbuf[:s.ifill])
		s.ipos = 0
		s.fillReq <- struct{}{}
	}

	s.ipos++
	s.pos++
	return s.buf[s.ipos]
}

// back undoes a previous call to next(), moving backward one byte in the internal buffer.
// as we only guarantee a lookback buffer size of one, any subsequent calls to back()
// before calling next() may panic
func (s *scanner) back() {
	if s.eof {
		return // looking ahead at EOF did not advance the scanner
	}
	if s.ipos <= 0 {
		panic("back buffer exhausted")
	}
	s.ipos--
	s.pos--
}
